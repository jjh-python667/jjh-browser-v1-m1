# JJH Browser V1.0 — M4 多账号并发管理器、Cookie 探测与崩溃自愈验收报告

- **阶段**：M4（多环境 CRUD、DPAPI 静态凭据保护、JSON/Netscape Cookie、4 环境并发与故障自愈）
- **状态**：DONE（`edge-compat` 真实内核 4 并发及故障注入全通过；离线 Cookie SQLite 注入标为诚实 `PARTIAL`）
- **实测宿主与内核**：Windows 11 家庭版普通用户中完整性；`MicrosoftEdge 157.0.4341.60`

---

## 一、核心实现（`crates/jjh-profile`）

1. **多环境目录布局与 SQLite 索引库（`ProfileManager`）**
   - 每个环境拥有独立隔离的 `profiles/<id>/user_data` 及独立 `cookies.json` Vault，通过 `registry.sqlite3`（WAL 模式）维护名称、分组、备注、归档状态、起始页、指纹配置及运行时状态。
   - **静态敏感凭据保护（`dpapi.rs`）**：代理密码在写入 SQLite 前调用 Win32 `CryptProtectData`（`CRYPTPROTECT_UI_FORBIDDEN`）以当前 Windows 用户身份加密封存为 `dpapi_hex_v1:...`，单测读取原始 `registry.sqlite3` 与 `-wal` 字节确认零明文密码落地。
   - **完整生命周期操作**：创建、分组与关键词检索、更新、归档限制、**克隆**（自动跳过 `jjh.profile.lock` / `Lock` / `Singleton*` 等锁文件，支持重算确定性指纹 Seed）、以及**安全删除阻断**（`Running` 状态或持有磁盘排他锁/原生锁时强制返回 `ProfileLocked` 拒绝删除）。

2. **JSON / Netscape Cookie 与 Edge 157 加密实测（`cookies.rs`）**
   - 支持标准 JSON 数组与 Netscape `cookies.txt` 双向导入导出及 Profile Vault 持久化（单测 `cookie_json_and_netscape_roundtrip` 验证）。
   - `probe_chromium_cookie_store` 对真机 `Local State` 及 `Default\Network\Cookies` SQLite 执行只读探测：实测 `Edge 157` 商业签名版在独立 `--user-data-dir` 下写入 **`v10` AES-256-GCM 密文**（`sqlite_row_count=1`，`has_dpapi_encrypted_key=true`，`has_app_bound_key=false`，`dpapi_key_unprotect_ok=true` 经 `CryptUnprotectData` 实测可解开用户密钥）。遵守不禁用沙箱、不开启未授权 CDP、不破坏内核文件之底线，V1 诚实定级为 `PARTIAL`（浏览器内真实隔离持久化 + JSON/Netscape Vault 交换，不离线硬改 `v10/v20` SQLite）。

3. **多进程机群调度与启动崩溃自愈（`ProfileFleet` + `reconcile_startup_state`）**
   - 每个启动中的 Profile 均由 `ProfileFleet` 拉起独立 `jjh-daemon.exe` 宿主进程，各自持有独立的 `JobObject(KILL_ON_JOB_CLOSE)`、`ProxyBridge` 本地端口与 `ExclusiveProfileLock`。
   - `reconcile_startup_state` 在管理端启动时核对全部 `Starting`/`Running`/`Stopping` 记录对应的 Daemon OS 存活状态及磁盘排他锁，对意外崩溃遗留状态自动回滚至 `Stopped`、清理过期 PID/端口，并记录审计事件 `startup_self_healing_recovered`。

---

## 二、真实桌面环境 4 并发与强杀自愈实测（`docs/m4/evidence/m4-concurrency.log`）

执行 `jjh-m4-runner.exe --browser edge-compat` 所得完整实机证据：

| 验证维度 | 实测观测值 | 结果 |
|---|---|---|
| **4 环境同时并发启动** | `concurrent_profiles=4`、`unique_proxy_ports=[49185, 50111, 55384, 57450]`、4 组独立 HttpAuth 上游标签 `via-m4-p1..p4` 全命中 | **REAL PASS** |
| **零串号与安全删除保护** | `zero_crosstalk=true`（各环境仅读取各自 Cookie / localStorage）；运行态调用 `delete_profile("p1")` 返回 `ProfileLocked` 拒绝删除（`safe_delete_blocked_while_running=true`） | **REAL PASS** |
| **故障注入：强杀 `p2` Daemon** | `TerminateProcess` 强杀 `p2` Daemon（PID `38448`）后：**`p2_cleanup_ms=77ms`**（远低于 `5000ms` 阈值），`p2` 整棵 Edge 进程树全数退出、本地代理端口及文件锁全数释放 | **REAL PASS** |
| **其余 3 环境持续隔离运行** | `survivors_1_3_4_all_alive=true`，`p1`/`p3`/`p4` 全程未中断 | **REAL PASS** |
| **自愈核对与 `p2` 立即重开** | `reconcile_startup_state` 清除 `p2` 遗留运行态后立即在同一 `user_data_dir` 重开成功（新 Browser PID `39568`），`p2_localstorage_persisted_after_kill=true`；`p1` 经 `WM_CLOSE` 正常刷盘重开后 `p1_cookie_persisted_after_wm_close=true`、`p1_localstorage_persisted_after_wm_close=true`（探测 `Default\Network\Cookies` 确认 1 条 `v10` 加密 Cookie） | **REAL PASS** |

---

## 三、全量质量与受保护基线门禁

- `cargo fmt --check`：`0`；`cargo clippy --all-targets -- -D warnings`：`0`
- `cargo test --workspace`：**`21/21` 通过**（9 Crate 全绿，包含 `jjh-profile` 3 项新增单测）
- **M1–M3 回归（`docs/m4/evidence/m1-m3-regression-stdout.log`）**：`m3-fingerprint=0`、`m2-proxy=0`、`normal-close=0`、`forced-kill=0`；进程计数 `EDGE=15->15`、`DAEMON=0`
- **受保护基线（`docs/m4/evidence/new-chat-7-accept-verify.log`）**：`new-chat-7-accept` `299/299 verified_ok`
