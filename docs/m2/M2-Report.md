# JJH Browser V1.0 — M2 独立代理桥、远端 DNS 与 WebRTC 防泄漏验收报告

- **阶段**：M2（独立本地代理桥 + DNS/WebRTC 防泄漏 + 预检阻断 + 鉴权与密钥脱敏）
- **状态**：DONE（`edge-compat` 真实内核全通过；官方 Google Chrome 仍保持诚实 `BLOCKED`）
- **实测宿主与内核**：Windows 11 家庭版普通用户中完整性；`MicrosoftEdge 157.0.4341.60`

---

## 一、架构与核心实现（`crates/jjh-proxy` 及 `jjh-daemon` / `jjh-kernel` 联动）

1. **纯 Rust 每配置独立本地代理桥（`jjh_proxy::ProxyBridge`）**
   - 仅绑定回环随机可用端口 `127.0.0.1:0`，禁止将代理密码通过 Chromium CLI 参数（`--proxy-server`、`--password`）或 `Default/Preferences` 明文落盘。
   - Chromium 内核统一通过无凭据 `--proxy-server=http://127.0.0.1:<port>` 接入本地桥，上游连接与凭据由 `jjh-proxy` 在 Rust 侧独立维护（支持 HTTP `CONNECT` / 明文 HTTP 上游 `Proxy-Authorization: Basic` 与纯 Rust SOCKS5 RFC 1928/1929 `ATYP=0x03` 域名远端解析）。
   - `UpstreamProxyConfig::Debug` 与 `sanitized_summary()` 强制隐藏 `password` 字段（单测 `debug_redacts_proxy_password` 验证通过）。

2. **Fail-Closed 代理预检与断流防护**
   - `preflight_proxy(cfg, 5000ms)` 在加锁及拉起浏览器前实测上游连通性与鉴权握手（HTTP 407 拒签、SOCKS5 RFC 1929 非 0 鉴权状态、不可达端口均返回 `ErrorCode::ProxyPreflightFailed`）。
   - 当 `fail_closed == true`（默认值）且预检失败时，`ProcessSupervisor::launch_with_config` 立即拒止启动而不产生幽灵窗口与无效进程树。
   - 同时修复了启动期失败时的 Named Pipe 错误帧回报及相对 `--user-data-dir` 解析问题（`std::path::absolute` + 同管道实例内直接返回 `IpcResponse::Error`）。

3. **远端 DNS 与 WebRTC 内网 IP 防泄漏**
   - 开启远端解析时，通过 `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1` 阻断本地 DNS 解析，结合 `ATYP=0x03` 域名直递 SOCKS5 上游或明文域名走 HTTP 上游。
   - 启用 WebRTC 防泄漏时，同时注入 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 与 `Default/Preferences` 中 `webrtc.ip_handling_policy = "disable_non_proxied_udp"`、`multiple_routes_enabled = false`、`nonproxied_udp_enabled = false`。

4. **为 M3 预留 Layer C HTTP 头对齐能力**
   - `HeaderRewriteRules` 已在 `ProxyBridge` 内建，可在 HTTP 明文路径按规则重写 `User-Agent`、`Accept-Language`、`Sec-CH-UA`、`Sec-CH-UA-Platform`、`Sec-CH-UA-Mobile`（供 M3 分层指纹引擎直接调用）。

---

## 二、真实桌面环境验收证据（`docs/m2/evidence/m2-proxy.log`）

以下均基于 `jjh-m1-runner.exe --suite m2-proxy --browser edge-compat` 针对真实 `MicrosoftEdge 157.0.4341.60` 桌面进程树及真实本地 `TestEchoServer` / `TestHttpAuthUpstream` / `TestSocks5AuthUpstream` 执行所得：

| 用例 | 分类 | 实测关键证据 | 结果 |
|---|---|---|---|
| **Case 1：错误密码 Fail-Closed 阻断** | `REAL` | 注入错误 HTTP 上游密码后，`preflight_proxy` 捕获上游 `407`，`launch_with_config` 返回 `[ProxyPreflightFailed]` 并阻断启动 Edge | **PASS** |
| **Case 2：双浏览器并发异构鉴权代理 & 密钥隔离** | `REAL` | Profile 1（本地端口 `50831`）经 HTTP Auth 上游成功注入 `X-Via-Upstream: upstream-http-egress` 抵达；Profile 2（本地端口 `61958`）经 SOCKS5 RFC 1929 Auth 上游以 `ATYP=0x03` 远端域名 `profile2.jjh.test:<port>` 抵达；实查两进程命令行与 `Default/Preferences` 均未出现明文密码 | **PASS** |
| **Case 3：真实 DOM `RTCPeerConnection` WebRTC 内网防泄漏** | `REAL` | 两独立 Edge 浏览器在 `/webrtc` 页面触发真实 ICE 收集并 POST `/report`，双方 `candidates` 均为 `.local` mDNS 混淆主机名，无 `192.168.*` / `10.*` / `172.16-31.*` 内网 IPv4 候选泄露 | **PASS** |
| **Case 4：`WM_CLOSE` 与强杀端口隔离回收** | `REAL` | 对 Profile 1 发送 `WM_CLOSE` 后，Profile 1 树与端口 `50831` 在 5s 内释放且 Profile 2 全程不受影响；随后对 Profile 2 Daemon 执行 `TerminateProcess`，Job 树与端口 `61958` 均在 5s 内完全回收 | **PASS** |

---

## 三、全量质量与受保护基线门禁复核

- **`cargo fmt --check`**：退出码 `0`
- **`cargo clippy --all-targets -- -D warnings`**：退出码 `0`（零警告）
- **`cargo test --workspace`**：退出码 `0`（7 Crate 共 15 项单元与 Win32 集成测试全部通过：`jjh-daemon` 1、`jjh-domain` 2、`jjh-kernel` 2、`jjh-network` 1、`jjh-platform-win` 6、`jjh-proxy` 2、`jjh-storage` 1）
- **`cargo build --workspace --bins`**：退出码 `0`
- **M1 核心回归（`docs/m2/evidence/m1-regression.log`）**：`normal-close 2/2`、`forced-kill 2/2`、`profile-lock-second-launch 2/2`、`handle-inheritance 3/3` 全 `REAL` 通过，进程泄漏前后对比（`EDGE_BEFORE=17 -> EDGE_AFTER=16`，`DAEMON_AFTER=0`）
- **受保护基线校验（`docs/m2/evidence/new-chat-7-accept-verify.log`）**：`new-chat-7-accept` 返回 `"ok": true, "total_entries": 299, "verified_ok": 299`

## 四、已知真实限制

- HTTPS 站点在隧道型 `CONNECT` 模式下基于 TLS 端到端加密，HTTP 明文改写头仅作用于非加密 HTTP 或配合自签根证书才可读明文；V1.0 坚持标准不劫持外部 HTTPS TLS 证书策略，HTTPS 层指纹在 M3 结合 Layer A/B（CLI + Preferences + DOM/扩展探针能力探测）协同处置。
- 官方 Google Chrome / 上游 Chromium 在当前普通用户宿主机仍属 `BLOCKED`（沿用 M1 实证结论），本轮全量实机由签名 `MicrosoftEdge 157.0.4341.60` 承担并独立标注为 `edge-compat`。
