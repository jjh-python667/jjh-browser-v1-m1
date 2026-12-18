# JJH Browser V1.0 — 终验交付报告与开箱即用启动手册

- **交付工作区**：`D:\Codex\Workspace\jjh-browser-v1-m1`
- **构建与宿主机环境**：Windows 11 家庭版普通用户中完整性权限（无 UAC 提权）；Rust `1.100.0`（`D:\devtools\rust`）
- **实测托管内核**：`Microsoft Edge 157.0.4341.60`（`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`，Microsoft Corporation 有效数字签名，SHA256 `2497874639116D8EDC3DE34B3FD83F72FA099112A5D2A426E1F08FCF39A99612`）
- **终验总结论**：**V1.0 按既定架构端到端验收通过**（全部 M1–M5 实机门禁 `PASS`、10 Crate 零警告、23/23 单测全通、受保护基线 `new-chat-7-accept` `299/299 verified_ok`，全部已确认平台能力与客观系统限制如实列于下方矩阵）。

---

## 一、一页纸开箱即用启动手册

### 1. 直接运行 Release 控制台（推荐）
在常规 Windows 普通用户终端运行：
```powershell
cd D:\Codex\Workspace\jjh-browser-v1-m1
.\target\release\jjh-app.exe --data-dir D:\JJH_Data --port 18900
```
- `jjh-app.exe` 会自动绑定 `127.0.0.1:18900`（如不传 `--port` 则分配随机可用本地端口），通过 Win32 CSPRNG 生成一次性鉴权 Token 并自动打开浏览器访问 `http://127.0.0.1:18900/#token=<TOKEN>`（终端也会打印 JSON 摘要）。
- 需要后台自动化测试或不自动弹窗时追加 `--no-open`；强制只允许 Google Chrome/Chromium（禁止 Edge 兼容回退）可传 `--browser official-only`。
- 必须确保同目录存在伴随宿主进程 `target\release\jjh-daemon.exe`。每个启动的浏览器环境均由独立 `jjh-daemon.exe` 托管（独立 `JobObject(KILL_ON_JOB_CLOSE)` + 独立 `127.0.0.1:0` 本地代理桥 + 独立文件排他锁）。

### 2. 一键复跑全量终验
```powershell
powershell -ExecutionPolicy Bypass -File D:\Codex\Workspace\jjh-browser-v1-m1\tools\run-v1-acceptance.ps1
```
成功输出标志：`V1_ACCEPTANCE=PASS EDGE=<N>-><N> DAEMON_OR_APP_AFTER=0 MANIFEST=0`。

---

## 二、M1 – M5 阶段验收总表

| 阶段 | 模块与 Crate | 核心实测覆盖项 | 最新回归实测证据（`docs/v1/evidence/`） | 结论 |
|---|---|---|---|---|
| **M1** | `jjh-domain`、`jjh-platform-win`、`jjh-kernel`、`jjh-storage`、`jjh-daemon` | `CREATE_SUSPENDED` 入 Job 后再 `ResumeThread`、`KILL_ON_JOB_CLOSE` 整树回收、`ERROR_MORE_DATA` 动态扩容、句柄继承白名单、Crypto 发布者验签、低权限/AppContainer 沙箱 Token 校验、Profile 双锁 | `normal-close 2/2`、`forced-kill 2/2`、`profile-lock-second-launch 2/2`、`handle-inheritance 3/3` 全 `REAL`（M1 初始批测另有 `launch 10/10`、`normal-close 10/10`、`forced-kill 20/20`、`job-membership 20/20`、`sandbox-token 10/10`、`profile-lock 10/10`、`second-launch 10/10` 等全数留档） | **DONE (REAL)** |
| **M2** | `jjh-proxy` | 纯 Rust `127.0.0.1:0` 每环境代理桥（HTTP Auth / SOCKS5 RFC1929）、407 鉴权 Fail-Closed 启动前阻断、命令行与 `Preferences` 零明文密码、`ATYP=0x03` 远端 DNS、DOM `RTCPeerConnection` WebRTC 仅 `.local` mDNS、5s 端口回收 | `m2-proxy 4/4 REAL` (`docs/v1/evidence/m2-stdout.log`) | **DONE (REAL)** |
| **M3** | `jjh-fingerprint` | 分层指纹计划、SplitMix64 同源 Seed 派生、矛盾指纹启动前 `FingerprintConsistencyError` 阻断、单配置重启一致、双配置并发隔离 + HTTP 请求头与 DOM 一致对齐、V2 定制内核钩子预留 | `m3-fingerprint 3/3 REAL` (`docs/v1/evidence/m3-stdout.log`) | **DONE (REAL)** |
| **M4** | `jjh-profile` | SQLite/WAL 索引 + DPAPI `CryptProtectData` 密码封存、克隆跳过锁、运行态拒绝删除、JSON/Netscape Cookie Vault 与 Edge SQLite 探测、4 环境同时并发 + 强杀 `p2` Daemon（**`78ms` 内整树/锁/端口清零**，其余 3 环境 100% 存活，自愈后同目录重开） | `m4-concurrency` (`ok=true`, `concurrent_profiles=4`, `unique_proxy_ports=[64006,60559,58643,58328]`, `p2_cleanup_ms=78`, `docs/v1/evidence/m4-stdout.log`) | **DONE (REAL)** |
| **M5** | `jjh-app`、`tools/` | `axum` 本地控制台（`127.0.0.1` + CSPRNG Bearer Token + CSRF `Origin` 校验 + `rust-embed` 中文单页 UI）、代理预检测试、指纹校验、Cookie 弹窗、诊断面板 | `m5-webui-e2e` (`app_exe=target/release/jjh-app.exe`, `unauth_401=401`, `bad_token_401=401`, `foreign_origin_403=403`, `safe_delete_blocked_409=409`, 并发双 Edge 启停全通过，`docs/v1/evidence/m5-webui-e2e.json`) | **DONE (REAL)** |

---

## 三、宿主机实际能力矩阵与诚实边界声明（`REAL` / `PARTIAL` / `BLOCKED`）

| 能力项 | 真实评级 | 实测依据与技术说明 |
|---|---|---|
| **官方 Google Chrome / 上游 Chromium 启动** | **`BLOCKED`** | 宿主机未安装官方 Google Chrome / 上游 Chromium；非提权用户运行 `winget install --scope user` 退出码 `-1978335216`；按底线坚决拒绝使用未签名第三方内核（已测 `D:\指纹浏览器\NexBrowser-kernels\154\chrome.exe` 验签失败 `-2146762496` 被拒绝）。待管理员权限安装官方 Chrome 后，适配器将自动识别启用。 |
| **Windows 11 桌面 Edge 兼容内核生命周期托管与沙箱** | **`REAL`** | `MicrosoftEdge 157.0.4341.60` 经 `WinVerifyTrust` + `CryptQueryObject` 验签为 `Microsoft Corporation` 后启用 `--browser edge-compat`，保持原生 Chromium 沙箱（未传 `--no-sandbox` 与未开远程 CDP）。 |
| **每环境独立代理桥、远端 DNS 与 WebRTC 防泄漏** | **`REAL`** | HTTP Auth、SOCKS5 鉴权、`ATYP=0x03` 远端解析、Fail-Closed 阻断与 mDNS WebRTC 候选隔离在真实 Edge 实测全通；**HTTP 请求头重写仅作用于明文 HTTP 代理路径，`HTTPS CONNECT` 为端到端 TLS 隧道透传（不伪造注入系统根证书）**，记为 **`PARTIAL`**（设计边界内）。 |
| **分层指纹控制：UA / Lang / Accept-Language / DPR / 窗口尺寸 & HTTP 头对齐** | **`REAL`** | Layer A/B/C 上述维度在同 Seed 重启及多环境并发中与服务端观测 HTTP 头 100% 一致对齐。 |
| **分层指纹控制：Windows 时区 `TZ`、商业版未打包扩展及 Canvas/WebGL/Audio/HW** | **`BLOCKED / RESERVED_V2`** | 经 Edge 157 实机探针（`docs/m3/evidence/edge-capability-probe.json`）实测：Windows 下 Chromium ICU 忽略 `TZ` 环境变量（保持 `Asia/Shanghai`），且商业签名版 `Edge 157` 静默忽略 `--load-extension`（`ext_injected=false`）。Canvas/WebGL/Audio/HardwareConcurrency 保持真实显卡/宿主机硬件值，已在 `V2KernelFingerprintPatch` 为 V2 定制编译内核预留标准接口。 |
| **多环境 Cookie 隔离持久化 & JSON/Netscape 导入导出** | **`REAL / PARTIAL`** | **环境间隔离与正常关闭持久化为 `REAL`**（`p1_cookie_persisted_after_wm_close=true`）；**离线加解密注入标为 `PARTIAL`**（实测 Edge 157 使用 `v10` DPAPI `CryptProtectData` AES-256-GCM，强杀时未到 30s SQLite 刷盘期不会落库，且 V1 不离线伪造 `v10/v20` 库表，改走 JSON/Netscape Vault 交换）。 |

---

## 四、最新全量构建、测试与基线守护核验

- `cargo fmt --check`：**退出码 `0`**
- `cargo clippy --all-targets -- -D warnings`：**退出码 `0`**（10 Crate 零警告）
- `cargo test --workspace`：**退出码 `0`**（**23/23** 单元与集成测试通过：`jjh-app` 2、`jjh-daemon` 1、`jjh-domain` 2、`jjh-fingerprint` 3、`jjh-kernel` 2、`jjh-network` 1、`jjh-platform-win` 6、`jjh-profile` 3、`jjh-proxy` 2、`jjh-storage` 1）
- `cargo build --release --bin jjh-app --bin jjh-daemon`：**退出码 `0`**
- 进程零泄漏核验：`EDGE=12->12`、`DAEMON_OR_APP_AFTER=0`
- 受保护交付基线核验（`docs/v1/evidence/new-chat-7-accept-verify.log`）：`new-chat-7-accept` **`299/299 verified_ok`**，零越界修改
