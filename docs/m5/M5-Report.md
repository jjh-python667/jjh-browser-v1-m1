# JJH Browser V1.0 — M5 单二进制本地控制台 Web UI 与全流程端到端验收报告

- **阶段**：M5（轻量化 `axum` 本地控制台 + 随机一次性鉴权 Token + `rust-embed` + 端到端一键终验）
- **状态**：DONE（Release 二进制与 Web API + 真实双 Edge 并发实测全通过）
- **核心二进制**：`target/release/jjh-app.exe` + 同目录伴随进程 `target/release/jjh-daemon.exe`

---

## 一、实现清单（`crates/jjh-app` 与 `tools/`）

1. **安全本地服务（`crates/jjh-app/src/{token,server,main}.rs`）**
   - 仅绑定 `127.0.0.1` 回环地址（支持 `--port <n>` 或默认 `127.0.0.1:0` 随机可用端口）。
   - 启动时通过 Win32 CryptoAPI（`CryptAcquireContextW` + `CryptGenRandom`）生成 256-bit（64 位十六进制）随机一次性鉴权 Token；通过 `#token=<TOKEN>` 注入浏览器本地会话并立即从地址栏剥离。
   - **API 严格鉴权与跨站拦截（`api_auth_middleware`）**：全部 `/api/*` 路由要求 `Authorization: Bearer <TOKEN>` 常量时间比对（缺失或错误一律返回 `401 Unauthorized`），同时校验 `Origin` 必须匹配本地 `127.0.0.1:<port>` / `localhost:<port>`（跨域来源一律拦截为 `403 Forbidden`）。
   - 关闭保护：接收 Ctrl+C 退出信号后自动调用 `ProfileFleet::stop_all` 向全部托管浏览器发送 `WM_CLOSE` 并等待锁与端口释放。

2. **内嵌中文单页控制台（`crates/jjh-app/assets/index.html`，`rust-embed` 编译进二进制）**
   - 环境总表：搜索、分组筛选、已归档切换、多选批量启动/批量 `WM_CLOSE` 关闭、单条操作（启动、关闭、编辑、克隆、Cookie、归档、安全删除）及实时运行态 PID/本地代理桥端口展示。
   - 右侧配置抽屉：代理协议配置 + 「测试代理连通性」直连 `preflight_proxy` 预检反馈、指纹预设与随机 Seed + 「校验一致性」阻断自相矛盾配置与诚实边界提示。
   - Cookie 管理弹窗与系统诊断弹窗：支持 JSON/Netscape Cookie 导入导出、`Default\Network\Cookies` 存储加密探测，以及内核数字签名、Job Tree、Sandbox 验证状态与官方 Chrome `BLOCKED` 明示。

3. **端到端一体化验收脚本（`tools/run-v1-acceptance.ps1` + `tools/m5-e2e-smoke.py`）**
   - 一键顺序覆盖 `fmt --check`、`clippy -D warnings`、`cargo test --workspace`、`debug`/`release` 编译、M1–M4 全实机套件、Release `jjh-app.exe` M5 API+双 Edge 实测及 `new-chat-7-accept` 299 文件校验。

---

## 二、真实终端实测证据（`docs/v1/evidence/m5-webui-e2e.json`）

| 测试项 | 实测结果 | 状态 |
|---|---|---|
| **HTTP 静态首页无令牌泄漏** | `GET /` 返回 `200`，包含中文控制台且 HTML 不内嵌任何静态 Token | **PASS** |
| **API 鉴权与 CSRF 阻断** | 无 Token `401`、错误 Token `401`、伪造 `Origin: http://evil.example` 返回 `403` | **PASS** |
| **环境创建与 DPAPI 脱敏** | 经 `/api/profiles` 创建 `m5-ui-a`、`m5-ui-b` 并实测 `/api/proxy/test` 预检及密钥 `***` 脱敏保存 | **PASS** |
| **Cookie 导入导出 API** | `/api/profiles/m5-ui-a/cookies/import` (Netscape) 与 `export?format=json` 往返一致 | **PASS** |
| **真机并发启动与安全删除保护** | 经 `/api/profiles/:id/start` 并发拉起真实 Edge（PID `61784`、`60624`），运行态请求 `DELETE` 返回 `409 Conflict (ProfileLocked)` | **PASS** |
| **批量 `WM_CLOSE` 清理与进程零残留** | `/api/profiles/batch/stop` 返回双环境 `wm_sent=1, remaining=0, lock_released=true`，总账 `EDGE=12->12`、`DAEMON_OR_APP_AFTER=0` | **PASS** |
