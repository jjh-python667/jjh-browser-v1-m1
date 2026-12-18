from __future__ import annotations
import http.client
import json
import os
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
        with urllib.request.urlopen(r, timeout=25) as resp:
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


def main():
    app_exe = pathlib.Path(sys.argv[1]).resolve()
    work_dir = pathlib.Path(sys.argv[2]).resolve()
    log_path = pathlib.Path(sys.argv[3]).resolve()
    if work_dir.exists():
        shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    ready_file = work_dir / "ready.json"
    data_dir = work_dir / "data"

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

    try:
        deadline = time.time() + 15
        while not ready_file.is_file() or ready_file.stat().st_size == 0:
            if time.time() > deadline:
                raise RuntimeError("timed out waiting for jjh-app ready-file")
            if proc.poll() is not None:
                raise RuntimeError(f"jjh-app exited early: {proc.stderr.read()}")
            time.sleep(0.1)

        ready = json.loads(ready_file.read_text(encoding="utf-8"))
        base = ready["base_url"]
        token = ready["token"]
        assert ready["bind_host"] == "127.0.0.1"

        # 1) HTML root serves 200 without leaking token
        st_root, html_root = req(base, "GET", "/")
        assert st_root == 200 and ("JJH Browser V1.0" in html_root or "JJH Browser V1.5" in html_root or "JJH Browser V2.0" in html_root or "JJH Browser · 一键多号隔离助手" in html_root), f"root failed: {st_root}"
        assert token not in html_root, "HTML must never embed static auth token!"

        # 2) Auth & CSRF checks
        st_unauth, _ = req(base, "GET", "/api/profiles", token=None)
        st_badtok, _ = req(base, "GET", "/api/profiles", token="0" * 64)
        st_csrf, _ = req(base, "GET", "/api/profiles", token=token, origin="http://evil.example")
        assert st_unauth == 401, f"expected 401 unauth, got {st_unauth}"
        assert st_badtok == 401, f"expected 401 badtok, got {st_badtok}"
        assert st_csrf == 403, f"expected 403 csrf, got {st_csrf}"

        # 3) Diagnostics check
        st_diag, diag = req(base, "GET", "/api/diagnostics", token=token)
        assert st_diag == 200 and diag["ok"] is True
        assert diag["kernel"]["official_chrome_ok"] is False
        assert "BLOCKED" in diag["kernel"]["official_chrome_status"]
        assert diag["kernel"]["active_binding"]["browser_kind"] == "MicrosoftEdge"

        # 4) Create two profiles via API
        st_c1, c1 = req(
            base,
            "POST",
            "/api/profiles",
            token=token,
            body={
                "profile_id": "m5-ui-a",
                "name": "M5 真实前端测试 A",
                "group_name": "V1-Smoke",
                "fingerprint_seed": 5001,
                "fingerprint_preset_idx": 0,
            },
        )
        st_c2, c2 = req(
            base,
            "POST",
            "/api/profiles",
            token=token,
            body={
                "profile_id": "m5-ui-b",
                "name": "M5 真实前端测试 B",
                "group_name": "V1-Smoke",
                "fingerprint_seed": 5002,
                "fingerprint_preset_idx": 1,
            },
        )
        assert st_c1 == 201 and st_c2 == 201

        # 5) Cookie import/export via API
        st_imp, imp = req(
            base,
            "POST",
            "/api/profiles/m5-ui-a/cookies/import",
            token=token,
            body={
                "format": "netscape",
                "payload": ".jjh.test\tTRUE\t/\tFALSE\t1893456000\tm5_sid\tok_v1\n",
            },
        )
        assert st_imp == 200 and imp["imported_count"] == 1
        st_exp, exp = req(base, "GET", "/api/profiles/m5-ui-a/cookies/export?format=json", token=token)
        assert st_exp == 200 and exp["count"] == 1 and "ok_v1" in exp["text"]

        # 6) Start BOTH real Edge windows via Web UI API
        st_s1, s1 = req(base, "POST", "/api/profiles/m5-ui-a/start", token=token, body={"stabilize_ms": 1800})
        st_s2, s2 = req(base, "POST", "/api/profiles/m5-ui-b/start", token=token, body={"stabilize_ms": 1800})
        assert st_s1 == 200 and s1["report"]["outer_job_present"] is True
        assert st_s2 == 200 and s2["report"]["browser_pid"] != s1["report"]["browser_pid"]

        # Verify running diagnostics & safe delete 409 block
        _, diag_live = req(base, "GET", "/api/diagnostics", token=token)
        assert len(diag_live["active_fleet"]) == 2
        st_del_block, del_block = req(base, "DELETE", "/api/profiles/m5-ui-a", token=token)
        assert st_del_block == 409 and del_block["error_code"] == "ProfileLocked"

        # 7) Batch graceful close (WM_CLOSE) & clean delete
        st_stop, stop_res = req(
            base,
            "POST",
            "/api/profiles/batch/stop",
            token=token,
            body={"profile_ids": ["m5-ui-a", "m5-ui-b"]},
        )
        assert st_stop == 200 and all(r["ok"] for r in stop_res["results"])

        st_d1, _ = req(base, "DELETE", "/api/profiles/m5-ui-a", token=token)
        st_d2, _ = req(base, "DELETE", "/api/profiles/m5-ui-b", token=token)
        assert st_d1 == 200 and st_d2 == 200

        evidence = {
            "ts_ms": int(time.time() * 1000),
            "suite": "m5-webui-e2e",
            "classification": "REAL",
            "ok": True,
            "app_exe": str(app_exe),
            "bind_host": ready["bind_host"],
            "bound_port": ready["port"],
            "auth_checks": {
                "html_200_no_token_leak": True,
                "unauth_401": st_unauth,
                "bad_token_401": st_badtok,
                "foreign_origin_403": st_csrf,
            },
            "started_browser_pids": [s1["report"]["browser_pid"], s2["report"]["browser_pid"]],
            "safe_delete_blocked_409": st_del_block,
            "batch_wm_close_results": stop_res["results"],
        }
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(evidence))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
