# JJH 一键多号隔离助手（Browser + Antigravity 双开隔离）实机验收报告

**日期：** 2026-11-19  
**运行环境：** Windows 11 Home（普通用户中完整性级别 `S-1-16-8192`，全程零 UAC / 零管理员提权）  
**受测产物：** Release `target\release\jjh-app.exe` + `target\release\jjh-daemon.exe`  
**自动化验收脚本：** `tools\run-companion-acceptance.ps1`  
**实机证据日志：** `docs\companion\evidence\companion-acceptance.json`

---

## 1. 核心架构与实现要点

1. **宿主 `jjhbuilds` 100% 向后兼容：**
   - 保留 `jjh-app.exe` 全部 CLI 参数（`--data-dir`, `--port`, `--browser`, `--no-open`, `--ready-file`）、仅监听 `127.0.0.1`、一次性随机 Bearer Token + Origin/Host CSRF 校验与 ready JSON 格式。
   - 保留全部 V1.0 / V1.5 / V2.0 API 与 `registry.sqlite3` 兼容性（通过 `ALTER TABLE profiles ADD COLUMN workspace_path TEXT` 平滑升级）。
2. **共享 M2 本地代理桥（`SharedProxyCoordinator`）：**
   - 每个账号工作组对应唯一 `SharedProfileProxy`（`127.0.0.1:<port>`），先启动浏览器还是先启动 Antigravity 都会复用同一本地端口。
   - 仅当浏览器与 Antigravity **两者均退出**后才释放代理端口；前置 Fail-Closed 预检不通过则拒绝启动；CLI 参数、环境变量与日志零明文代理密码。
3. **Antigravity 物理隔离与嵌套 Job Object：**
   - 严格落在 `<data-dir>\profiles\<profile_id>\companions\antigravity\{user-data,extensions,gemini-data}`，并持有独立 `jjh.antigravity.lock` 排他锁。
   - 通过 `CREATE_SUSPENDED` → `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` → `ResumeThread` 启动，剥离宿主继承的 `ANTIGRAVITY_*` / `CHROME_DEVTOOLS_MCP_JS` 环境变量并保留 `USERPROFILE` 与 `D:\devtools\rust` 工具链。
   - 克隆账号不复制 `companions` 目录；运行态删除返回 `409 Conflict`。
4. **傻瓜式中文界面（`crates/jjh-app/assets/index.html`）：**
   - 默认主界面仅保留「`+ 新建账号工作组`」（名字 + 一行粘贴代理 +「`点我测代理`」+ 可选工作目录）与每卡三大按钮（「`🚀 一键启动工作组（双开）`」、「`🔗 粘贴授权链接登录`」、「`⏹ 一键安全关闭`」+「`卡死强关`」）及红绿状态灯；原有 V1/V1.5/V2 全部专业能力收拢于「`高级设置与诊断`」。

---

## 2. 实机双开验收结果（`companion-acceptance.json`）

| 验收项 | 实测结果 | 证据摘要 |
|---|---|---|
| Release 非默认 `--data-dir` + `--port 0` + 鉴权 | **PASS** | `ui_ok=true`，未带 Token 返回 `401` |
| Antigravity 自动发现与校验 | **PASS** | 发现 `D:\devtools\Antigravity\Antigravity.exe` (`2.29.0.0`)，`ProductName=Antigravity`、`CompanyName=Google`、`SHA-256=946AA7EBE4C3A82069423CEBF849B1E8FC0B3FB7A58A5A2CC264F44C46A422E0`；Authenticode 为 `NotSigned`，诚实标记为 `local_binary_pinned` |
| 账号 A / B 同时双开隔离 | **PASS** | A (`browser_pid=39080`, `antigravity_pid=58564`, Job 4 进程, 共享代理 `:64534`, 代理流量 `stub_a_hits=62`) 与 B (`browser_pid=31084`, `antigravity_pid=56280`, Job 4 进程, 共享代理 `:63289`, 代理流量 `stub_b_hits=54`) 并发独立运行，目录完全隔离（`iso_dirs_ok=true`） |
| 命令行零明文密码 | **PASS** | `cmd_secret_leak=false` |
| 运行态删除拦截 | **PASS** | `delete_running_status=409` |
| `open-url` 专属浏览器登录 | **PASS** | `open_url_ok=true` |
| 共享代理引用计数释放 | **PASS** | 仅关 A 的 Antigravity 后浏览器与 `:64534` 保持存活（`true`）；再关 A 的浏览器后端口释放（`true`） |
| 强杀 5 秒内回收与删除 | **PASS** | `force_kill_ms=74`（`<5000ms`），`force_kill_clean=true`，`delete_after_kill_ok=true` |
| 宿主 Antigravity 进程零误伤 | **PASS** | `before_host_antigravity_count=7` → `after_host_antigravity_count=7`（`host_antigravity_unchanged=true`），`stray_jjh_procs=0` |

---

## 3. 诚实边界说明（`REAL` / `PARTIAL` / `OS_SHARED`）

- **Electron `user-data` / `extensions` / `%APPDATA%\Antigravity` / Windows 凭据管理器 / HTTP(S) 代理路由：** `REAL`（完全隔离，见 `docs/companion/Antigravity-Probe.md`）。
- **Antigravity 二进制签名状态：** 本机 `D:\devtools\Antigravity\Antigravity.exe` (`2.29.0.0`) 未附带 Authenticode 数字签名（`NotSigned`），系统已按 `PE ProductName=Antigravity + CompanyName=Google + SHA-256` 锁定并明确标示为 `local_binary_pinned`（不冒充已签名）。
- **`USERPROFILE` 与 `%USERPROFILE%\.gemini\antigravity-ide` / `D:\devtools\rust`：** `OS_SHARED`（有意保留 `USERPROFILE` 以确保用户在隔离 Antigravity 终端内可正常使用 `cargo`/`rustup` 等开发工具）。
- **受保护外部基线 `new-chat-7-accept`：** 我方未修改任何文件；只读校验为 `297/299`（仅 `core/v24_platform.py` 与 `tools/launch_d_platform.py` 于此前 `15:41:11` 被并发外部会话修改）。
