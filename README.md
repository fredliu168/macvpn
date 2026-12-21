# svpn-mac

从零自研的 H3C iNode 兼容 SSL VPN 客户端（macOS 目标）。协议核心用 Rust 编写，只有标准 TLS/XML/Base64 依赖，没有搬运现成 VPN 客户端代码。

当前状态：**协议核心 + 命令行工具 `svpnctl` + 最小 SwiftUI 菜单栏外壳骨架**。Windows 开发机上已通过单元测试与模拟网关集成测试，并对真实网关完成了证书指纹探测与网关能力发现；真实账号登录、真实 `NET_EXTEND` 数据流和 macOS 上的 `utun` 实连需要在 Mac 上用你的账号验收。最初的实现调研与方案对比见 [docs/可行性报告.md](docs/可行性报告.md)。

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
| `src/bin/svpnctl.rs` | CLI：`probe` / `discover` / `login` / `connect` / `doctor` |
| `tests/mock_gateway.rs` | 本地模拟 TLS 网关：坏指纹不泄漏 HTTP、分块发现 XML、登录编码、Cookie、NET_EXTEND、双向帧回显 |
| `macos/SVPNMenuBar/App.swift` | SwiftUI 菜单栏/窗口壳：配置、`probe`/`discover` 调用、在 Terminal 中发起连接（密码在终端隐藏输入） |
| `macos/Resources/console-connect.sh` | 隐藏输入口令 → 经 stdin 交给 `sudo svpnctl connect`，不把口令放进 argv/环境变量/磁盘 |
| `scripts/build-macos-app.sh` | 在 macOS 上构建 release 核心与 `dist/SVPN.app`（默认 ad-hoc 签名，可用 `CODESIGN_IDENTITY` 指定） |

## 本机实测记录（Windows 开发机）

`cargo test --all-targets`：12 个单元测试 + 2 个模拟网关集成测试全部通过。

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

这说明真实网关上：TLS 1.3 握手、证书 SHA-256 固定、`SSLVPN-Client/3.0` 触发的 302 发现流程、chunked XML 解析都按预期工作。口令登录与隧道阶段尚未对这台上线网关提交过凭据。

## 已实现的协议要点

1. **指纹固定优先于一切**：`--servercert` 必填；在 TLS 握手阶段比较网关证书 DER 的 SHA-256，不匹配立即中止，HTTP 与口令不会发出；没有跳过校验的开关。
2. **发现**：`GET /svpn/index.cgi` 必须带 `User-Agent: SSLVPN-Client/3.0`（其他 UA 实测返回 404）。网关返回 `302 Location: /client_getinfo.cgi`，客户端只跟随同源重定向，解析 `<gatewayinfo><auth>...<url>...`。
3. **登录**：向发现的 `login` 地址 POST `request=<percent-encoded XML>`，UA 为 `SSLVPN-Client/7.0`；XML 内的口令先做一次 RFC 3986 百分号编码，整个 XML 再编码一次；包含语言、OS、MAC 与 22 字节版本 `<private>` token。
4. **版本 token**：`[0x01, 0x16] + 20 字节`；明文为 `LANG(2) 0x11 VERSION(10) 0x00 0x00 0x00`，后接 4 字节随机数，经两轮 XOR 混淆。该算法已用 iNode PC 7.3 日志里的真实 token 解码验证（得到 `CH\x11V7.30-0598`）。
5. **隧道握手**：认证成功必须拿到 `svpnginfo` Cookie。新开一条同指纹 TLS 连接，发送 `NET_EXTEND / HTTP/1.1`，带 `Host`、`Cookie`、`MAC-Address`、`Content-Length: 0`；解析响应头 `IPADDRESS`、`SUBNETMASK`（前缀长度或点分掩码）、`GATEWAY`、`ROUTES`、`EXCLUDE ROUTES`、`WINS`、`KEEPALIVETIME`。
6. **数据帧**：`01 00 <大端 u16 长度> <IPv4 报文>`，长度等于 IPv4 报文总长（校验 version/IHL/total length）；解码器容忍粘包与拆包，拒绝未知帧类型。/ `ROUTES` 中格式不合法的条目会保留在 `unparsed_routes` 中提示，不参与安装。
7. **失败处理**：服务器返回 `result=Failed` 时只返回网关的 `replyMessage`，不重试口令、不自动跨登录方式重试，避免误触发账号锁定。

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

### 构建 macOS 菜单栏 App（需在 Mac 上）

```sh
./scripts/build-macos-app.sh
open dist/SVPN.app
```

依赖：Xcode Command Line Tools、Rust 工具链、Homebrew 不需要。脚本会编译本机架构的 `svpnctl` 与 `SVPN.app`。当前 GUI 是骨架：配置保存在 UserDefaults，`Probe`/`Discover` 在界面内运行并显示输出；“Connect in Terminal…” 会让 Terminal 运行随包的隐藏口令脚本，再由 `sudo svpnctl connect` 建隧道。密码不保存在 App 内。生成产物默认 ad-hoc 签名，正式分发需要 Developer ID、公证，以及后续的原生特权 helper（不要用管理员终端当长期方案）。

## 尚未完成 / 下一步

- 在 Mac 上用真实账号验证 `/svpn/vpnuser/login_submit.cgi` 新式登录流程与 `NET_EXTEND` 实连。若本网关拒绝 `/_xml/login.cgi` 旧式入口，下一步实现新式入口（`<private>` 追加 `CURRENT_CHALLENG_TIME=...;LAST_CHALLENGE_TIME=...` 的挑战流程；核心编码算法已在 `makePrivateContent` 反汇编中确认）。
- 验证码图片识别、SMS/IMC 二次认证、证书/智能卡认证尚未实现；发现 XML 显示本网关当前 `vldimg=false`、仅口令认证。
- macOS 后端与 SwiftUI 源码尚未在真实 Mac 上编译运行（本轮开发机为 Windows；已安装 `aarch64-apple-darwin` 的 Rust 标准库，但 Windows 上缺少 `ring` 所需的 C 交叉编译器，交叉 `cargo check` 停在 `cc: program not found`，故 macOS 侧代码只做了静态审阅）。
- 原生日特权 helper（SMAppService/launchd + Unix socket）、Keychain 集成、签名公证。
- IPv6、DNS 拆分、默认全隧道、DTLS/UDP 加速（如网关启用）与睡眠唤醒后重连。
- 本实现基于 iNode PC 7.3 E0598 的静态/日志分析与本网关公开发现接口；其他网关版本可能需要差异适配。

## 许可

MIT。测试证书与私钥仅位于 `tests/fixtures/`，供本地模拟网关使用，不要在真实环境信任。
