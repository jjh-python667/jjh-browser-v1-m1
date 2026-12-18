# JJH Browser — 12-Crate Rust Multi-Environment Isolation Workspace

面向 Windows 11 家庭版（普通用户免提权）的 **12-Crate Rust 多环境浏览器与伴随进程隔离原型**：基于 Win32 `JobObject` 进程树托管、独占 Profile 文件锁、每环境独立代理桥、分层硬件指纹一致性校验、DPAPI + Argon2id/AES-256-GCM 凭证/快照保护与仅监听 `127.0.0.1` 的本地控制台。

*A 12-crate Rust workspace for non-admin Windows 11 process supervision, per-profile proxy isolation, deterministic fingerprint planning, encrypted `.jjhbak` snapshots, and a loopback-only Axum control plane.*

---

## 核心能力与 12-Crate 架构 · Architecture

| Crate | 职责 |
| :--- | :--- |
| `jjh-domain` | 领域模型、环境配置、状态机与跨模块错误类型 |
| `jjh-platform-win` | Win32 原语封装：`CreateProcessW(CREATE_SUSPENDED, bInheritHandles=FALSE)`、`JobObject(KILL_ON_JOB_CLOSE)`、`WM_CLOSE` 优雅退出、`TokenIntegrityLevel` / `AppContainer` 沙箱证据、DPAPI `CryptProtectData` 与 `WinVerifyTrust` 签名校验 |
| `jjh-kernel` | 浏览器与伴随客户端适配器（官方 Chrome / Chromium / Edge 兼容内核 / 伴随进程隔离），严格区分签名来源 |
| `jjh-network` | 出口 IP 探测、网络健康检查与连接诊断 |
| `jjh-proxy` | 纯 Rust 每环境独立 `127.0.0.1:0` 代理桥（HTTP Auth / SOCKS5 RFC1929）、Fail-Closed 鉴权预检、远端 DNS (`ATYP=0x03`)、离线 GeoIP (`maxminddb`) 地域对齐 |
| `jjh-fingerprint` | 分层指纹规划、SplitMix64 同源 Seed 派生、54+ 真实 Windows 设备模板库与启动前矛盾指纹阻断 |
| `jjh-storage` | Profile 目录布局、独占文件锁 (`jjh.profile.lock`) 与浏览器原生锁隔离 |
| `jjh-daemon` | 单环境独立守护进程（独立 JobObject + 独立代理桥 + 独立互斥锁），异常强杀整树回收 |
| `jjh-profile` | SQLite/WAL 索引、安全删除保护、JSON/Netscape Cookie Vault 与并发启停编排 |
| `jjh-sync` | 纯 Rust Win32 多窗口群控同步（`WH_MOUSE_LL` / `WH_KEYBOARD_LL` + 全局 `Ctrl+Alt+S` 急停） |
| `jjh-backup` | `Argon2id` + `AES-256-GCM` 认证加密 `.jjhbak` 快照导出与跨机迁移 |
| `jjh-app` | 仅绑定 `127.0.0.1` 的 Axum 本地管理控制台（CSPRNG 一次性 Bearer Token + CSRF `Origin` 校验 + 嵌入式中文单页 UI） |

---

## 安全与诚实边界 · Security & Honesty Rules

- **绝不降级浏览器原生沙箱**：严禁传入 `--no-sandbox`，严禁开启未鉴权远程调试端口 (`--remote-debugging-port`)。
- **绝不伪装内核身份**：`OfficialChromiumAdapter` 严格区分 `GoogleChrome`、`UpstreamChromium`、`MicrosoftEdge`（仅兼容模式）与第三方签名/未签名内核，拒绝加载未验签的第三方内核二进制。
- **HTTPS 透明边界**：不伪造或注入系统根证书；HTTP 请求头对齐作用于明文代理路径，`HTTPS CONNECT` 保持端到端 TLS 透传。
- **零明文凭据落盘**：命令行与 `Preferences` 禁止出现明文代理密码；本机状态通过 Win32 DPAPI 封存，跨机备份统一走 `Argon2id + AES-256-GCM`。
- **数据目录不入库**：`data/`（GeoIP `.mmdb`、第三方浏览器内核、本机浏览器 Profile 与 Cookies）和 `target/` 均已通过 `.gitignore` 严格排除。

---

## 快速开始 · Quick Start

### 1. 环境要求

- **Windows 10 / 11 (x64)**，普通用户权限即可（无需 UAC 提权）
- **Rust stable toolchain**（参见 [`rust-toolchain.toml`](./rust-toolchain.toml)）
- 官方签名的 **Google Chrome** 或 **Microsoft Edge**
- *(可选)* 离线 GeoIP 数据库：将免费 DB-IP City Lite `.mmdb` 放到 `<data-dir>\geoip\dbip-city-lite.mmdb` 或仓库根目录 `data\geoip\dbip-city-lite.mmdb`（缺失时自动回退到内置离线映射表）

### 2. 构建与测试

```powershell
cargo fmt --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace -- -D warnings
```

### 3. 启动本地控制台

```powershell
cargo build --release --bin jjh-app --bin jjh-daemon
.\target\release\jjh-app.exe --data-dir .\.jjh_browser_data --port 18900
```

启动后控制台仅监听 `127.0.0.1:18900`，自动生成一次性 CSPRNG Bearer Token 并打开浏览器控制面板；传入 `--no-open` 可关闭自动弹窗。

---

## 文档索引 · Documentation

- [快速使用手册 (`docs/QUICKSTART.md`)](./docs/QUICKSTART.md)
- [V1.0 终验交付报告 (`docs/V1-Final-Acceptance-Report.md`)](./docs/V1-Final-Acceptance-Report.md)
- [V1.5 验收报告 (`docs/v1.5/V1.5-Acceptance-Report.md`)](./docs/v1.5/V1.5-Acceptance-Report.md)
- [研发进展总览 (`docs/V1-Progress.md`)](./docs/V1-Progress.md)
- [伴随进程隔离报告 (`docs/companion/Antigravity-Isolation-Report.md`)](./docs/companion/Antigravity-Isolation-Report.md)

---

## License

[MIT](./LICENSE)
