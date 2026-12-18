# JJH Browser V1.0 — M3 分层可插拔指纹隔离层验收报告

- **阶段**：M3（分层可插拔指纹引擎 + 一致性校验 + 实机能力矩阵核实 + V2 内核钩子接口预留）
- **状态**：DONE（`edge-compat` 真实内核全通过；官方 Google Chrome 为 `BLOCKED`；Layer D 与 OS ICU `TZ` 能力边界如实报告）
- **实测宿主与内核**：Windows 11 家庭版普通用户中完整性；`MicrosoftEdge 157.0.4341.60`

---

## 一、核心实现（`crates/jjh-fingerprint`）

1. **能力声明与实机探测模型（`KernelCapability`）**
   - 先对真机 `msedge.exe 157.0.4341.60` 执行非提权实测探测（证据留存于 `docs/m3/evidence/edge-capability-probe.json`），核实并编码各层真实边界：
     - **Layer A（CLI/窗口指标）**：`--user-agent`、`--lang`、`--accept-lang`、`--force-device-scale-factor`、`--window-size` 为 `SupportedReal`；Windows 下 Chromium ICU 忽略 `TZ` 环境变量（保持宿主 `Asia/Shanghai`），诚实标记为 `BlockedOnSignedRetail`。
     - **Layer B（Profile `Preferences`）**：`intl.accept_languages` 及 WebRTC 防护策略为 `SupportedReal`（确保在 `validate_and_build_args` 之后再写入合并配置，不被默认值覆盖）。
     - **Layer C（HTTP 代理桥改写层）**：经 `jjh-proxy::ProxyBridge` 重写 `User-Agent`、`Accept-Language`、`Sec-CH-UA`、`Sec-CH-UA-Platform`、`Sec-CH-UA-Mobile`（并注入 `Connection: close` 确保同页面后续 `fetch("/report")` 请求同样经过重写），诚实标记为 `PartialHttpOnly`（HTTPS 仍坚持端到端透传而不做未授权根证书 MITM）。
     - **Layer D（未签名扩展与 Canvas/WebGL/Audio/HW 钩子）**：真机实测签名商业版 `Edge 157` 下即便传 `--load-extension` 亦返回 `ext_injected=false`（`BlockedOnSignedRetail`），故在正式适配器继续禁止非受控 `--load-extension`，并通过 `V2KernelFingerprintPatch`（含确定性 `seed`、`canvas_noise_seed`、`audio_noise_seed`、`hardware_concurrency`、`device_memory_gb`、`timezone_id`、`webgl_vendor`、`webgl_renderer`）为 V2 定制编译 Chromium 内核预留标准接口（`ReservedV2KernelHook`）。

2. **同源稳定 Seed 派生与严格一致性校验**
   - `FingerprintProfile::from_seed_and_preset` 基于 SplitMix64 从单 `seed` 确定性派生全套参数及 `V2KernelFingerprintPatch`。
   - `validate_fingerprint` 在启动浏览器前强制阻断自相矛盾的指纹组合（返回 `ErrorCode::FingerprintConsistencyError`）：跨 OS 的 UA 与 `Sec-CH-UA-Platform`/WebGL 冲突、Windows 宿主伪造非 Windows OS、Desktop UA 与 `Sec-CH-UA-Mobile=?1` 冲突、`locale` 与首选 `Accept-Language` 主标签不一致、HTTP 头控制字符注入以及越界缩放/窗口尺寸。

---

## 二、真实桌面环境验收证据（`docs/m3/evidence/m3-fingerprint.log`）

| 用例 | 分类 | 实测关键证据 | 结果 |
|---|---|---|---|
| **Case 1：自相矛盾指纹启动前阻断** | `REAL` | 注入 `Windows` 宿主 + `Macintosh` UA，Daemon 在创建 Edge 窗口前返回 `[FingerprintConsistencyError] os_family=Windows contradicts user_agent or sec_ch_ua_platform` | **PASS** |
| **Case 2：单配置跨重启稳定性（`A1` vs `A2`）** | `REAL` | 同 Seed `1001` Profile 重启两次访问 `/fp`：`ua` 均为 `Chrome/155.0.4254.45 Edg/155.0.4254.45`、`language="en-US"`、`dpr=1`、`outer=1280x800`、`screen=1920x1080`、`canvas_hash=1921169293`、`webgl_renderer` 及 HTTP 请求头 `user-agent`/`accept-language`/`sec-ch-ua` 完全一致 | **PASS** |
| **Case 3：双配置并发隔离 + JS/HTTP 一致性对齐** | `REAL` | Profile A（`seed=1001`, `en-US`, `dpr=1`, `Chrome/155`）与 Profile B（`seed=2002`, `ja`, `dpr=1.5`, `screen=853x480`, `Chrome/156`）同时运行并访问 `/fp`；两端 DOM 与 HTTP 服务端均观测到彼此完全隔离、且各配置内部 `JS navigator.userAgent == HTTP User-Agent`、`JS language` 与 `HTTP Accept-Language` 严格对齐 | **PASS** |

---

## 三、全量质量与受保护基线门禁

- `cargo fmt --check`：`0`；`cargo clippy --all-targets -- -D warnings`：`0`
- `cargo test --workspace`：`18/18` 通过（新增 `jjh-fingerprint` 3 项单元验证）
- 回归测试（`docs/m3/evidence/m1-m2-regression-stdout.log`）：`m2-proxy 4/4`、`normal-close 2/2`、`forced-kill 2/2`、`profile-lock-second-launch 2/2` 全部 `REAL` 通过，进程计数 `EDGE=15->15`、`DAEMON=0`
- 受保护基线（`docs/m3/evidence/new-chat-7-accept-verify.log`）：`new-chat-7-accept` `299/299 verified_ok`
