from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request


def req(base_url: str, method: str, path: str, token: str | None = None, body=None, origin: str | None = None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    if origin is not None:
        headers["Origin"] = origin
    r = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def spawn_app(app_exe: pathlib.Path, data_dir: pathlib.Path, ready_file: pathlib.Path):
    proc = subprocess.Popen(
        [
            str(app_exe),
            "--port",
            "0",
            "--no-open",
            "--data-dir",
            str(data_dir),
            "--ready-file",
            str(ready_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 15
    while not ready_file.is_file() or ready_file.stat().st_size == 0:
        if time.time() > deadline:
            proc.kill()
            raise RuntimeError(f"timed out waiting for {ready_file}")
        if proc.poll() is not None:
            raise RuntimeError(f"jjh-app exited early: {proc.stderr.read()}")
        time.sleep(0.1)
    ready = json.loads(ready_file.read_text(encoding="utf-8"))
    return proc, ready


def stop_proc(proc: subprocess.Popen):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    app_exe = pathlib.Path(sys.argv[1]).resolve()
    work_dir = pathlib.Path(sys.argv[2]).resolve()
    log_path = pathlib.Path(sys.argv[3]).resolve()
    if work_dir.exists():
        shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    proc1 = None
    proc2 = None
    try:
        proc1, ready1 = spawn_app(app_exe, work_dir / "data1", work_dir / "ready1.json")
        base1 = ready1["base_url"]
        tok1 = ready1["token"]

        # 1) Root HTML & security posture
        st_root, html_root = req(base1, "GET", "/")
        assert st_root == 200 and ("JJH Browser V1.5" in html_root or "JJH Browser V2.0" in html_root), f"root failed: {st_root}"
        assert tok1 not in html_root, "HTML leaked auth token"
        st_unauth, _ = req(base1, "GET", "/api/diagnostics")
        st_badtok, _ = req(base1, "GET", "/api/diagnostics", token="x" * 32)
        st_csrf, _ = req(base1, "GET", "/api/diagnostics", token=tok1, origin="http://evil.example")
        assert st_unauth == 401 and st_badtok == 401 and st_csrf == 403

        # 2) Diagnostics: 54 hardware templates + offline GeoIP DB
        st_diag, diag = req(base1, "GET", "/api/diagnostics", token=tok1)
        assert st_diag == 200 and diag["ok"] is True
        v15cap = diag["v15_capabilities"]
        assert v15cap["hardware_template_count"] >= 50, f"templates={v15cap}"
        assert v15cap["geo_db"]["ready"] is True, f"geo_db not ready: {v15cap}"

        # 3) GeoIP lookup + aligned hardware template preview
        st_geo, geo = req(base1, "GET", "/api/geoip/lookup?ip=133.242.0.1", token=tok1)
        assert st_geo == 200 and geo["geo"]["country_code"] == "JP"
        assert geo["geo"]["timezone_id"] == "Asia/Tokyo"

        st_fp, fp_prev = req(
            base1,
            "POST",
            "/api/fingerprint/preview",
            token=tok1,
            body={
                "seed": 2026,
                "use_hardware_templates": True,
                "template_idx": 0,
                "auto_geo_align": True,
                "geo_ip": "133.242.0.1",
            },
        )
        assert st_fp == 200 and fp_prev["fingerprint"]["locale"] == "ja-JP"
        assert fp_prev["fingerprint"]["timezone_id"] == "Asia/Tokyo"
        assert fp_prev["fingerprint"]["hardware_template_id"], "missing hardware_template_id"

        # 4) Dual real Edge launch + /api/sync/start -> /api/sync/status -> /api/sync/stop -> batch stop
        for pid, name, seed, tidx in [
            ("webui-sync-m", "WebUI Sync 主控", 7101, 0),
            ("webui-sync-f", "WebUI Sync 从控", 7102, 1),
        ]:
            st_c, _ = req(
                base1,
                "POST",
                "/api/profiles",
                token=tok1,
                body={
                    "profile_id": pid,
                    "name": name,
                    "group_name": "V15-WebUI",
                    "fingerprint_seed": seed,
                    "fingerprint_preset_idx": tidx,
                },
            )
            assert st_c == 201, f"create {pid} failed: {st_c}"

        st_sm, sm = req(base1, "POST", "/api/profiles/webui-sync-m/start", token=tok1, body={"stabilize_ms": 1800})
        st_sf, sf = req(base1, "POST", "/api/profiles/webui-sync-f/start", token=tok1, body={"stabilize_ms": 1800})
        assert st_sm == 200 and st_sf == 200
        assert sm["report"]["browser_pid"] != sf["report"]["browser_pid"]

        st_sync_go, sync_go = req(
            base1,
            "POST",
            "/api/sync/start",
            token=tok1,
            body={"master_profile_id": "webui-sync-m", "follower_profile_ids": ["webui-sync-f"]},
        )
        assert st_sync_go == 200 and sync_go["sync"]["active"] is True
        assert sync_go["sync"]["master_hwnd"] and len(sync_go["sync"]["follower_hwnds"]) == 1

        st_sync_st, sync_st = req(base1, "GET", "/api/sync/status", token=tok1)
        assert st_sync_st == 200 and sync_st["sync"]["active"] is True

        st_sync_stop, sync_stop = req(
            base1,
            "POST",
            "/api/sync/stop",
            token=tok1,
            body={"reason": "e2e_panic_stop"},
        )
        assert st_sync_stop == 200 and sync_stop["sync"]["active"] is False
        assert sync_stop["sync"]["stop_reason"] == "e2e_panic_stop"

        st_bstop, bstop = req(
            base1,
            "POST",
            "/api/profiles/batch/stop",
            token=tok1,
            body={"profile_ids": ["webui-sync-m", "webui-sync-f"]},
        )
        assert st_bstop == 200 and all(r["ok"] for r in bstop["results"])

        # 5) v10 Cookie import + probe + Encrypted .jjhbak Export -> Second-Root Import (Wrong PW 401 -> Good PW 200)
        st_imp, imp = req(
            base1,
            "POST",
            "/api/profiles/webui-sync-m/cookies/import",
            token=tok1,
            body={
                "format": "netscape",
                "payload": ".v15ui.test\tTRUE\t/\tFALSE\t1893456000\tv15_ui_sid\ttok_webui_7788\n",
            },
        )
        assert st_imp == 200 and imp["imported_count"] == 1
        st_probe, probe = req(base1, "GET", "/api/profiles/webui-sync-m/cookies/probe", token=tok1)
        assert st_probe == 200 and probe["probe"]["classification"] == "REAL"
        assert "v10" in probe["probe"]["cipher_prefixes"]

        bak_file = work_dir / "webui_migration.jjhbak"
        st_bexp, bexp = req(
            base1,
            "POST",
            "/api/backup/export",
            token=tok1,
            body={
                "profile_ids": ["webui-sync-m"],
                "passphrase": "E2eBakPass!55",
                "include_user_data_snapshot": True,
                "output_path": str(bak_file),
            },
        )
        assert st_bexp == 200 and bak_file.is_file()
        assert b"tok_webui_7788" not in bak_file.read_bytes(), "plaintext cookie leaked into .jjhbak!"

        # Launch second independent Web UI server rooted at data2
        proc2, ready2 = spawn_app(app_exe, work_dir / "data2", work_dir / "ready2.json")
        base2 = ready2["base_url"]
        tok2 = ready2["token"]

        st_badpw, badpw = req(
            base2,
            "POST",
            "/api/backup/import",
            token=tok2,
            body={"passphrase": "WRONG", "backup_path": str(bak_file), "overwrite_existing": True},
        )
        assert st_badpw == 401 and badpw["error_code"] == "BackupAuthFailed"

        st_okpw, okpw = req(
            base2,
            "POST",
            "/api/backup/import",
            token=tok2,
            body={"passphrase": "E2eBakPass!55", "backup_path": str(bak_file), "overwrite_existing": True},
        )
        assert st_okpw == 200 and okpw["report"]["imported_profiles"] == ["webui-sync-m"]
        assert okpw["report"]["restored_cookies_total"] == 1

        st_exp2, exp2 = req(base2, "GET", "/api/profiles/webui-sync-m/cookies/export?format=json", token=tok2)
        assert st_exp2 == 200 and exp2["count"] == 1 and "tok_webui_7788" in exp2["text"]

        evidence = {
            "ts_ms": int(time.time() * 1000),
            "suite": "v1.5-webui-e2e",
            "classification": "REAL",
            "ok": True,
            "app_exe": str(app_exe),
            "hardware_template_count": v15cap["hardware_template_count"],
            "geoip_sample": geo["geo"],
            "fp_preview_aligned_locale": fp_prev["fingerprint"]["locale"],
            "fp_preview_template_id": fp_prev["fingerprint"]["hardware_template_id"],
            "sync_started_master_hwnd": sync_go["sync"]["master_hwnd"],
            "sync_started_follower_hwnds": sync_go["sync"]["follower_hwnds"],
            "sync_stop_reason": sync_stop["sync"]["stop_reason"],
            "cookie_probe": probe["probe"],
            "backup_sha256": bexp["report"]["sha256"],
            "backup_wrong_pass_http_status": st_badpw,
            "backup_restored_cookies_total": okpw["report"]["restored_cookies_total"],
        }
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(evidence))
    finally:
        if proc1 is not None:
            stop_proc(proc1)
        if proc2 is not None:
            stop_proc(proc2)
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
