# JJH Browser — 一键多号隔离助手与全功能快速使用手册（Windows 11 普通用户免提权版）

## 0. 日常三步上手（傻瓜式「专属浏览器 + 专属 Antigravity」双开）
1. **新建账号工作组**：点右上角「`+ 新建账号工作组`」→ 填账号名（如 `Google 主号 01`）→ 一行粘贴代理（支持 `ip:port:user:pass` / `user:pass@ip:port` / `http://` / `socks5://` / 留空直连）→ 点「`点我测代理`」确认通畅后保存。
2. **一键双开**：点卡片「`🚀 一键启动工作组（双开）`」，系统自动用同一条独享代理同时拉起隔离的专属浏览器与专属 Antigravity 客户端（互不串号）。
3. **授权登录与安全关闭**：点「`🔗 粘贴授权链接登录`」粘贴 OAuth 登录地址直接在专属浏览器中打开；用完点「`⏹ 一键安全关闭`」安全退出并释放代理端口（卡死时可用「`卡死强关`」）。

---

## 1. 环境准备

- **操作系统**：Windows 10 / Windows 11（普通用户中完整性权限 `S-1-16-8192` 即可运行）
- **浏览器内核**：
  - 优先使用官方签名 Google Chrome；若仅本机已安装官方签名 Microsoft Edge，可配合兼容开关（`jjh-app.exe` 默认允许 `edge-compat`）运行。
  - **严格保留浏览器原生多进程沙箱**（严禁 `--no-sandbox` 与未鉴权远程调试端口 `--remote-debugging-port`）。
- **离线 GeoIP 数据库（DB-IP City Lite `.mmdb`，0 元免授权）**：
  - 仓库已缓存免费 DB-IP City Lite 数据库至 `data\geoip\dbip-city-lite.mmdb`。
  - 如需手动更新或离线摆放，请将解压后的 `.mmdb` 放到启动目录的 `<data-dir>\geoip\dbip-city-lite.mmdb` 或仓库根目录 `data\geoip\dbip-city-lite.mmdb`。若在线下载失败，系统也会自动回退至内置离线 IP 段映射表以保证基础地域对齐。

---

## 2. 一键编译与启动控制台

在 PowerShell 中设置本地工具链并启动本地管理端（仅监听 `127.0.0.1`，随机一次性 Bearer Token 保护所有写操作）：

```powershell
$env:RUSTUP_HOME = 'D:\devtools\rust\.rustup'
$env:CARGO_HOME  = 'D:\devtools\rust\.cargo'
$env:Path        = "D:\devtools\rust\.cargo\bin;D:\devtools\rust\bin;$env:Path"
Set-Location 'D:\Codex\Workspace\jjh-browser-v1-m1'

cargo build --release --bin jjh-app --bin jjh-daemon
.\target\release\jjh-app.exe --data-dir .\.jjh_browser_data
```

启动后将自动弹出带随机一次性鉴权锚点（`http://127.0.0.1:<port>/#token=<token>`）的浏览器控制面板；传入 `--no-open --ready-file <path>` 可用于无桌面弹窗或脚本托管。

---

## 3. 核心功能操作指南

1. **创建隔离环境与真实硬件指纹（54 套库）**
   - 点击右上角「`+ 新建环境`」，填写名称与分组。
   - 在 **真实 Windows 设备模板库（54+ 硬件画像）** 栏点击「`一键随机真实设备`」或调整确定性 `Seed`，可点击「`校验一致性`」预先检查显卡参数、`User-Agent`、`locale`、`Accept-Language`、`DPR` 与分辨率的一致性（拒绝跨端混搭）。
2. **独立代理桥与离线 GeoIP 地域联动**
   - 在抽屉的 **独立代理桥** 中选择 HTTP 或 SOCKS5，配置 Host/Port/用户名/密码（密码使用 Win32 DPAPI 按当前 Windows 账户加密落盘）。
   - 勾选「`按代理出口 IP 自动对齐地域 (语言/时区/经纬度)`」，点击「`测试代理 & GeoIP 匹配`」可实时预览出口 IP 对应的国家、城市、时区（IANA Timezone）、语言及经纬度；启动前亦会自动执行出口 IP 检测并更新地域对齐字段（例如日本节点自动下发 `--lang=ja-JP` 与 `Accept-Language: ja-JP,ja;q=0.9,en-US;q=0.8`）。
3. **`v10 DPAPI` 真免登 Cookie 导入 / 导出**
   - 先确保目标环境处于「**已停止**」状态（通过面板「批量关闭 (`WM_CLOSE`)」或「停止」关闭）。
   - 在环境操作列点击 **Cookie 导入/导出**，支持 JSON 数组或 Netscape `cookies.txt` 格式。
   - 系统自动读写 `UserData\Default\Network\Cookies` 及 `Local State` 的 `DPAPI` + `AES-256-GCM (v10)` 密文。若检测到受 Chromium 最新系统权限保护的 `v20` App-Bound Encryption 密钥，会直接拒绝伪写并明确提示原因（不伪造假成功）。
4. **Win32 多窗口群控同步与急停**
   - 同时启动 ≥ 2 个隔离环境后，在页面上方 **Win32 多窗口群控同步** 条选择主控 `Master` 环境并点击「`开启群控同步`」。
   - 纯 Rust `WH_MOUSE_LL` / `WH_KEYBOARD_LL` 仅当 `Master` 为前台激活窗口时捕获事件，通过归一化 `(nx, ny)` 坐标经 `PostMessageW` 投递至后台 `Follower` 窗口，同时不会阻断系统正常键鼠输入。
   - **紧急制动（三种路径任选）**：
     - 键盘任意窗口全局按下 **`Ctrl + Alt + S`**（`WH_KEYBOARD_LL` + `RegisterHotKey` 双重兜底急停）；
     - 点击面板红色「`急停同步 (Ctrl+Alt+S)`」按钮；
     - 关闭 `Master` 或目标 `Follower` 窗口，同步循环检测到句柄失效后自动解除关联。
5. **一键加密快照备份与跨机迁移（`.jjhbak`）**
   - 点击顶栏「`加密备份 / 跨机迁移`」，输入 ≥ 4 字符口令即可导出单个或多个环境的 `.jjhbak` 快照（使用 `Argon2id` 密钥派生 + `AES-256-GCM` 认证加密）。
   - 导出前在内存中解密源端 DPAPI 代理密码与 `v10` Cookie，并以新口令重新整包加密，`.jjhbak` 内**绝不明文落地代理密码或登录 Cookie**，同时跳过 Chromium 缓存大目录与互斥锁文件。
   - 迁移至另一数据目录或另一台 Windows 电脑后，在控制面板上传/选择 `.jjhbak` 并输入口令即可完成跨机还原并用目标机 DPAPI 重新封存（口令错误将明确返回 `401 BackupAuthFailed`）。

---

## 4. 一键验收与回归命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\Codex\Workspace\jjh-browser-v1-m1\tools\run-v1.5-acceptance.ps1
```

该脚本将依次执行格式化检查、`clippy -D warnings`、全部工作区单元测试、Debug/Release 编译、`V1.0 (M1~M5)` 实机回归、`jjh-v15-runner`（5 大 V1.5 模块实机双 Edge 验收）、`v15-webui-e2e.py`（Release 版控制台 API 端到端）、进程残留核对与基线校验。
