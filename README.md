# svpn-mac

从零自研的 H3C iNode 兼容 SSL VPN 客户端（macOS 目标）。协议核心用 Rust 编写，只有标准 TLS/XML/Base64 依赖，没有搬运现成 VPN 客户端代码。

当前状态：**协议核心 + 命令行工具 `svpnctl` + SwiftUI macOS App（主窗口 + 菜单栏）**。Windows 开发机上已通过单元测试与模拟网关集成测试，并用真实账号对真实网关完成了完整连接验证：固定指纹 TLS → 登录 → `NET_EXTEND` → Wintun 虚拟网卡 → 经隧道 ICMP 往返 3/3。macOS 上已完成 Rust 核心、隧道内 ICMP、`utun` 实连与 SwiftUI App 的实机验收（见下）。真实网关的地址、账号与口令不写入仓库。最初的实现调研与方案对比见 [docs/可行性报告.md](docs/可行性报告.md)。

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/tls/mod.rs` | 基于 rustls + ring 的固定指纹 TLS；`probe_certificate` 仅握手取证书指纹 |
| `src/http.rs` | 最小 HTTP/1.1 客户端：Content-Length、chunked、EOF、Cookie、同源重定向 |
| `src/discovery.rs` | `GET /svpn/index.cgi`（UA 必须为 `SSLVPN-Client/3.0`）→ 跟随 302 → 解析 `<gatewayinfo>` XML |
| `src/auth.rs` | iNode v7 兼容登录 XML、口令双重编码、版本 `<private>` token 编码、响应解析；绝不自动重试 |
| `src/tunnel.rs` | `NET_EXTEND / HTTP/1.1` 握手、下发参数解析、IPv4 4 字节帧头编解码、粘包/拆包 |
| `src/platform/mod.rs` | 路由选择与安全校验：拒绝默认路由、拒绝捕获网关自身的网段、应用 `EXCLUDE ROUTES` |
| `src/platform/macos.rs` | macOS `utun`（`PF_SYSTEM`/`SYSPROTO_CONTROL`）+ `ifconfig`/`route` 后端，仅 macOS 编译 |
| `src/platform/windows.rs` | Windows 真连测试后端：动态加载官方 amd64 `wintun.dll`（0.14.1），创建临时 Wintun 适配器 + `netsh` 地址/路由，退出时清理；仅 Windows 编译 |
| `src/bin/svpnctl.rs` | CLI：`probe` / `discover` / `login` / `tunnel-test` / `icmp-test` / `connect` / `doctor` |
| `tests/mock_gateway.rs` | 本地模拟 TLS 网关：坏指纹不泄漏 HTTP、分块发现 XML、登录编码、Cookie、NET_EXTEND、双向帧回显 |
| `macos/SVPNMenuBar/App.swift` / `AppModel.swift` / `Views.swift` | SwiftUI 主窗口 + 菜单栏 App：配置保存、探测证书/网关能力、登录测试/ICMP 测试、管理员授权连接/断开、状态与日志 |
| `macos/Resources/AppIcon.icns` / `AppIcon-1024.png` | App 图标（盾牌+挂锁+隧道环），由 `scripts/make-app-icon.sh` 用 AppKit + SF Symbols 生成 |
| `scripts/build-macos-app.sh` | 在 macOS 上构建 release 核心与 `dist/SVPN.app`（默认 ad-hoc 签名，可用 `CODESIGN_IDENTITY` 指定） |

## 本机实测记录（Windows 开发机 / macOS）

`cargo test --all-targets`：14 个单元测试 + 2 个模拟网关集成测试全部通过。

对真实网关的验证（不涉及账号口令；公网仓库中已隐去真实地址与证书指纹，下面用占位符表示）：

```text
$ svpnctl probe https://vpn.example.com:4430
gateway: vpn.example.com:4430
cert-sha256-hex: <64位十六进制证书指纹>
cert-sha256-base64: <base64证书指纹>

$ svpnctl discover https://vpn.example.com:4430 --servercert <同一指纹>
gateway: vpn.example.com:4430
auth: password=true cert=false dkey=false vldimg=false
url.login: /_xml/login.cgi
url.logout: /_xml/logout.cgi
url.checkonline: /_xml/checkonline.cgi
url.challenge: /_xml/login_challenge.cgi
```

这说明真实网关上：TLS 1.3 握手、证书 SHA-256 固定、`SSLVPN-Client/3.0` 触发的 302 发现流程、chunked XML 解析都按预期工作。

**Windows 真实连接测试（2026-12-21，脱敏记录）：**

- `svpnctl login`：真实账号一次登录成功，拿到隧道会话 Cookie（未打印）。
- `svpnctl tunnel-test`：`NET_EXTEND` 成功，网关下发隧道地址、内网网关、`KEEPALIVETIME` 与 12 条 IPv4 路由。
- `svpnctl connect`（Windows Wintun 测试后端，管理员权限）：Wintun 驱动 0.14 加载成功，临时适配器 Up，静态地址与 `--route` 安装成功；对隧道内网关执行 `ping -n 3` 得到 **3/3 回复（约 20 ms）**。30 秒后自动断开，`packets: wintun->gateway=86 gateway->wintun=3`，退出码 0，测试适配器与路由已自动清理。
- 测试凭据在本地进程内存中从已保存的 iNode profile 解密后直接经 stdin 交给 `svpnctl`，未写入命令行、环境变量、仓库或日志。测试后修复了两个仅影响 Windows 实测的问题：路由安全校验改为只保护外部 TLS 网关地址（隧道内网关应可路由）；Wintun 读到的 IPv6/ND 包直接跳过。

**macOS 实连测试（2026-12-21，脱敏记录）：**

- `cargo test --all-targets`：14 个单元测试 + 2 个模拟网关集成测试通过。
- 真实网关：`probe` / `discover` / `login` / `tunnel-test` 均成功；`NET_EXTEND` 下发隧道地址、隧道网关、30s keepalive 与 12 条 IPv4 路由。
- 新增 `svpnctl icmp-test`（直接走 `NET_EXTEND` 发 IPv4/ICMP，无需 utun 或 root）：隧道网关 3/3 回复（约 7 ms），网关推送的内网网段一个目标 2/2 回复（约 8 ms）。
- `sudo svpnctl connect --route <隧道网关网段> --seconds 12`：成功创建 `utun`、配置隧道地址并安装路由；经 utun ping 隧道网关收到回复（首包发出时路由尚未装好，随后 2/2 回复约 16–18 ms）。到期自动断开，路由与 utun 已清理，默认路由未变。
- SwiftUI App（`dist/SVPN.app`，ad-hoc 签名）编译、启动并验收：主窗口表单、探测证书、网关能力、登录测试、ICMP 测试均经界面验证成功；「连接 VPN」经系统管理员授权后创建 `utunN`、安装 12 条网关路由并显示已连接，持续 1 分 42 秒（期间内网一台 Linux 主机的 22 端口可达）；「断开连接」约 1 秒完成并 `SVPN_GUI_EXIT=0`，路由与 utun 清理干净。
- 实测中发现并修复：网关下发的 30s `KEEPALIVETIME` 之前未使用，空闲约 30 秒连接被网关 reset。现在数据循环每 22 秒（3/4 间隔）向隧道网关发一个 ICMP Echo Request 保活，可保持连接超过 30 秒（1 分 42 秒仍正常）。
- 管理员授权上下文中 SIGINT/SIGTERM 未让进程退出（kill 返回 0 但无效）；新增 `svpnctl connect --stop-file PATH` 由数据循环轮询文件优雅停止，GUI 断开走该路径；helper 保留 SIGINT→SIGTERM→SIGKILL 兜底。
- macOS 上尚未完成：原生特权 helper / Developer ID 签名公证；DNS、IPv6、全隧道未实现。

## 已实现的协议要点

1. **指纹固定优先于一切**：`--servercert` 必填；在 TLS 握手阶段比较网关证书 DER 的 SHA-256，不匹配立即中止，HTTP 与口令不会发出；没有跳过校验的开关。
2. **发现**：`GET /svpn/index.cgi` 必须带 `User-Agent: SSLVPN-Client/3.0`（其他 UA 实测返回 404）。网关返回 `302 Location: /client_getinfo.cgi`，客户端只跟随同源重定向，解析 `<gatewayinfo><auth>...<url>...`。
3. **登录**：向发现的 `login` 地址 POST `request=<percent-encoded XML>`，UA 为 `SSLVPN-Client/7.0`；XML 内的口令先做一次 RFC 3986 百分号编码，整个 XML 再编码一次；包含语言、OS、MAC 与 22 字节版本 `<private>` token。
4. **版本 token**：`[0x01, 0x16] + 20 字节`；明文为 `LANG(2) 0x11 VERSION(10) 0x00 0x00 0x00`，后接 4 字节随机数，经两轮 XOR 混淆。该算法已用 iNode PC 7.3 日志里的真实 token 解码验证（得到 `CH\x11V7.30-0598`）。
5. **隧道握手**：认证成功必须拿到 `svpnginfo` Cookie。新开一条同指纹 TLS 连接，发送 `NET_EXTEND / HTTP/1.1`，带 `Host`、`Cookie`、`MAC-Address`、`Content-Length: 0`；解析响应头 `IPADDRESS`、`SUBNETMASK`（前缀长度或点分掩码）、`GATEWAY`、`ROUTES`、`EXCLUDE ROUTES`、`WINS`、`KEEPALIVETIME`。
6. **数据帧**：`01 00 <大端 u16 长度> <IPv4 报文>`，长度等于 IPv4 报文总长（校验 version/IHL/total length）；解码器容忍粘包与拆包，拒绝未知帧类型。/ `ROUTES` 中格式不合法的条目会保留在 `unparsed_routes` 中提示，不参与安装。
7. **失败处理**：服务器返回 `result=Failed` 时只返回网关的 `replyMessage`，不重试口令、不自动跨登录方式重试，避免误触发账号锁定。网关的中文回包可能是 GBK：`HttpResponse::body_text` 先严格按 UTF-8 解码，失败后回退到 GB18030（GBK 超集）。

## 使用

### 构建与测试（Windows 或 macOS 开发机）

```sh
cargo test --all-targets
cargo build --release
```

### 查证书与网关能力（无需 root、无需账号）

```sh
svpnctl probe https://HOST:PORT
svpnctl discover https://HOST:PORT --servercert <64位十六进制或base64证书SHA256>
```

### macOS 上连接

需要 macOS、root 权限（`utun` 创建与路由安装）以及 Rust 工具链：

```sh
cargo build --release --locked
read -rs SVPN_PW            # 隐藏输入，不回显
printf '%s\n' "$SVPN_PW" | sudo ./target/release/svpnctl connect https://vpn.example.com:4430 \
  --servercert REPLACE_WITH_GATEWAY_CERT_SHA256 \
  --username '<你的账号>' --password-stdin \
  --route 172.16.0.0/16 --gateway-routes --mtu 1400
unset SVPN_PW
```

- 口令仅从 stdin 第一行读入，不接受命令行参数；不会写入日志。
- `--route` 可重复；`--gateway-routes` 追加网关下发且未被 `EXCLUDE ROUTES` 排除的网段；默认拒绝 `0.0.0.0/0` 和会捕获网关 IP 的网段。
- 连接期间创建 `utunN`，配置 `MTU`（默认 1400），添加选中 IPv4 路由；Ctrl-C/SIGTERM 时经 Drop 清理已添加的路由，关闭 fd 后接口自动回收。
- 当前不修改 DNS，不分流 IPv6，不做默认全隧道。
- 自签名证书会轮换；指纹失效时 `probe` 重新获取并与管理员核对后更新配置。

无需 root 的隧道数据面诊断（不创建 utun，直接经 `NET_EXTEND` 发 IPv4/ICMP）：

```sh
printf '%s\n' "$SVPN_PW" | ./target/release/svpnctl icmp-test https://vpn.example.com:4430 \
  --servercert REPLACE_WITH_GATEWAY_CERT_SHA256 --username '<你的账号>' --password-stdin \
  --target <隧道网关> --count 3 --seconds 1
```

### Windows 真实连接测试（使用官方 Wintun 驱动）

Windows 数据面只用于验收协议核心，不是发布目标。需要管理员终端，并把官方 Wintun 0.14.1 的 `bin/amd64/wintun.dll` 放在 `svpnctl.exe` 同目录；`wintun.dll` 不纳入仓库。

```powershell
# 先看网关下发的参数（不创建网卡、不需要管理员）
svpnctl tunnel-test https://vpn.example.com:4430 --servercert REPLACE_WITH_GATEWAY_CERT_SHA256 `
  --username '<账号>' --password-stdin --seconds 3

# 完整数据面测试；--seconds 到时自动断开并清理
svpnctl connect https://vpn.example.com:4430 --servercert REPLACE_WITH_GATEWAY_CERT_SHA256 `
  --username '<账号>' --password-stdin --route 10.20.0.0/24 --mtu 1400 --seconds 30
```

`connect` 会创建唯一名称 `SVPNTest<PID>` 的临时 Wintun 适配器，地址按 `/32` 配置，仅安装 `--route` 指定和（可选）`--gateway-routes` 的 IPv4 网段；退出时删除路由并由 Wintun 关闭适配器。它不修改默认路由和 DNS。

### 构建 macOS 菜单栏 App（需在 Mac 上）

```sh
./scripts/build-macos-app.sh
open dist/SVPN.app
```

依赖：Xcode Command Line Tools、Rust 工具链，不需要 Homebrew。脚本会编译本机架构的 `svpnctl` 与 `SVPN.app`，并修正 `arm64 → aarch64-apple-darwin` 的 Rust target 映射。

GitHub Actions（`.github/workflows/build-macos.yml`）：push 到 `main`、打 `v*` tag、PR 或手动触发时，在 `macos-latest` 上执行 `cargo test --all-targets --locked`、`./scripts/build-macos-app.sh`，把 `SVPN.app` 打成 `SVPN-macOS-<arch>.zip` 并上传为 `SVPN-macOS-<sha>` artifact（保留 14 天）。

图标由 `scripts/make-app-icon.sh` 生成并随构建拷入 `Contents/Resources/AppIcon.icns`（`Info.plist` 的 `CFBundleIconFile=AppIcon`）；如需重画，改 `scripts/make-app-icon.swift` 后重跑脚本。

App 功能：网关/指纹/用户名/路由/MTU 保存在 UserDefaults，密码默认只在进程内存（SecureField）中；勾选「保存密码到钥匙串」后存入 macOS 登录钥匙串（`service=dev.yg.svpn`、`account=vpn-password`），下次启动自动填回，取消勾选即删除；可以探测证书并一键填入指纹、查询网关能力、从「诊断」菜单运行登录测试/隧道内 ICMP 测试/`doctor`；主窗口有「运行日志」，连接时日志实时刷新。主窗口为窄版单列布局（默认宽 300、高 652；最小宽 280，可缩放）。

App 是菜单栏常驻应用（`Info.plist` 的 `LSUIElement=true`，不显示 Dock 图标）：左键单击状态栏图标直接显示/恢复主窗口；右键菜单提供显示窗口、连接/断开 VPN、退出。点窗口关闭按钮或黄色最小化按钮都只是隐藏到状态栏，主窗口的状态栏图标始终在，再次点击即可显示。

应用主菜单提供标准「编辑」菜单（撤销/重做/剪切/复制/粘贴/全选，⌘Z/⌘X/⌘C/⌘V/⌘A），密码框可正常粘贴；⌘M 隐藏到状态栏。

「连接 VPN」通过系统管理员授权对话框运行 root 侧的短生命周期 helper（`osascript … with administrator privileges`）。每次连接会在 `/private/tmp` 下建 0700 的临时目录，放入 svpnctl 副本、helper 脚本和 0600 的一次性密码文件；helper 启动 `svpnctl connect` 后等待，GUI 解析 stdout 更新状态。「断开连接」写 stop 文件，`svpnctl` 数据循环轮询该文件后优雅退出并清理路由；helper 在 4 秒未退出时按 SIGINT → SIGTERM → SIGKILL 兜底，也监视 GUI 的 PID（App 意外退出时自动发起断开）。临时目录和密码文件随连接结束删除。

连接空闲时，客户端按 `NET_EXTEND` 下发的 `KEEPALIVETIME` 的 3/4 间隔（30s → 22s）向隧道网关发 ICMP Echo Request 保活；网关约 30 秒收不到数据/保活会 reset 连接。

生成产物默认 ad-hoc 签名；正式分发仍需要 Developer ID、公证，以及后续的原生特权 helper（当前每次连接都会弹管理员授权框，`osascript` 方案是过渡实现）。

## 尚未完成 / 下一步

- Windows 上用真实账号验证了 `/_xml/login.cgi` 旧式入口、`NET_EXTEND` 与 Wintun 数据面（见上）。若其他网关版本拒绝该入口，下一步实现 `/svpn/vpnuser/login_submit.cgi` 新式入口（`<private>` 追加 `CURRENT_CHALLENG_TIME=...;LAST_CHALLENGE_TIME=...` 的挑战流程；核心编码算法已在 `makePrivateContent` 反汇编中确认）。
- 验证码图片识别、SMS/IMC 二次认证、证书/智能卡认证尚未实现；实测网关 `vldimg=false`、仅口令认证。
- 原生特权 helper（SMAppService/launchd + Unix socket）、签名公证。
- IPv6、DNS 拆分、默认全隧道、DTLS/UDP 加速（如网关启用）与睡眠唤醒后重连。
- 本实现基于 iNode PC 7.3 E0598 的静态/日志分析与本网关公开发现接口；其他网关版本可能需要差异适配。

## 许可

MIT。测试证书与私钥仅位于 `tests/fixtures/`，供本地模拟网关使用，不要在真实环境信任。
