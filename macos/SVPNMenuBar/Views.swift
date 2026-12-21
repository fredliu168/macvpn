import AppKit
import SwiftUI

/// Compact, narrow main-window content. The window itself is a plain NSWindow owned by
/// AppDelegate (so the app can live in the menu bar and restore the window on a click).
struct ContentView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            header
            if model.busyLabel != nil {
                busyRow
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    gatewayCard
                    accountCard
                    actionBar
                    logCard
                }
                .padding(8)
            }
        }
        .frame(minWidth: 260, minHeight: 420)
        .background(Color(nsColor: .windowBackgroundColor))
        .alert(
            "SVPN",
            isPresented: Binding(
                get: { model.alertMessage != nil },
                set: { newValue in if !newValue { model.alertMessage = nil } }
            )
        ) {
            Button("好", role: .cancel) { model.alertMessage = nil }
        } message: {
            Text(model.alertMessage ?? "")
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 8) {
            ZStack {
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(Color.accentColor.opacity(0.14))
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            }
            .frame(width: 28, height: 28)
            VStack(alignment: .leading, spacing: 0) {
                Text("SVPN").font(.headline.weight(.semibold))
                Text("H3C SSL VPN").font(.caption2).foregroundStyle(.secondary)
            }
            Spacer(minLength: 4)
            statusBadge
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
    }

    private var busyRow: some View {
        HStack(spacing: 5) {
            ProgressView().controlSize(.mini)
            Text(model.busyLabel ?? "")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.bottom, 5)
    }

    private var statusBadge: some View {
        HStack(spacing: 5) {
            Circle().fill(statusColor).frame(width: 6, height: 6)
            Text(model.statusTitle).font(.caption.weight(.medium))
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Capsule().fill(statusColor.opacity(0.14)))
        .foregroundStyle(statusColor)
        .accessibilityIdentifier("statusBadge")
    }

    private var statusColor: Color {
        switch model.state {
        case .connected: return .green
        case .connecting, .disconnecting: return .orange
        case .failed: return .red
        case .disconnected: return .secondary
        }
    }

    // MARK: Gateway

    private var gatewayCard: some View {
        SectionCard(title: "网关", systemImage: "network") {
            VStack(alignment: .leading, spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 4) {
                        Text("网关地址").font(.caption2).foregroundStyle(.secondary)
                        Spacer(minLength: 4)
                        Button("探测证书") { model.probe() }
                            .controlSize(.small)
                            .font(.caption)
                            .disabled(model.state.isBusy || model.busyLabel != nil)
                            .accessibilityIdentifier("probeButton")
                    }
                    TextField("https://vpn.example.com:4430", text: $model.gateway)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .font(.system(.callout, design: .monospaced))
                        .disabled(model.state.isBusy)
                        .accessibilityIdentifier("gatewayField")
                }
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 4) {
                        Text("证书 SHA-256（hex 或 base64）")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 4)
                        Button("网关能力") { model.discover() }
                            .controlSize(.small)
                            .font(.caption)
                            .disabled(model.state.isBusy || model.busyLabel != nil)
                            .accessibilityIdentifier("discoverButton")
                    }
                    TextField("64 位十六进制，或 44 字符 base64", text: $model.pin)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .font(.system(.caption, design: .monospaced))
                        .disabled(model.state.isBusy)
                        .accessibilityIdentifier("pinField")
                }
                if let fp = model.detectedFingerprint {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 4) {
                            Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
                            Text("探测到指纹").font(.caption2).foregroundStyle(.secondary)
                            Spacer(minLength: 4)
                            Button("填入") {
                                model.pin = fp
                                model.detectedFingerprint = nil
                            }
                            .controlSize(.small)
                            .font(.caption)
                            .accessibilityIdentifier("useFingerprintButton")
                        }
                        Text(fp)
                            .font(.system(size: 9, design: .monospaced))
                            .lineLimit(2)
                            .textSelection(.enabled)
                            .help(fp)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 4)
                    .background(RoundedRectangle(cornerRadius: 5).fill(Color.green.opacity(0.10)))
                }
                if let auth = model.authSummary {
                    Text("认证：\(auth)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: Account and routes

    private var accountCard: some View {
        SectionCard(title: "账户与路由", systemImage: "person.badge.key") {
            VStack(alignment: .leading, spacing: 7) {
                field("用户名") {
                    TextField("VPN 用户名", text: $model.username)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .accessibilityIdentifier("usernameField")
                }
                field("密码") {
                    HStack(spacing: 4) {
                        Group {
                            if model.showPassword {
                                TextField("VPN 密码", text: $model.password)
                            } else {
                                SecureField("VPN 密码", text: $model.password)
                            }
                        }
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .accessibilityIdentifier("passwordField")

                        Button {
                            model.showPassword.toggle()
                        } label: {
                            Image(systemName: model.showPassword ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.borderless)
                        .help(model.showPassword ? "隐藏密码" : "显示密码")
                    }
                }
                field("额外路由（逗号或换行分隔）") {
                    TextField("例如 172.16.0.0/16", text: $model.routes)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .font(.system(.caption, design: .monospaced))
                        .accessibilityIdentifier("routesField")
                }
                HStack(alignment: .bottom, spacing: 8) {
                    field("MTU") {
                        TextField("1400", text: $model.mtu)
                            .textFieldStyle(.roundedBorder)
                            .controlSize(.small)
                            .frame(width: 56)
                            .accessibilityIdentifier("mtuField")
                    }
                    Toggle("同时安装网关下发的路由", isOn: $model.gatewayRoutes)
                        .font(.caption)
                        .controlSize(.small)
                        .accessibilityIdentifier("gatewayRoutesToggle")
                }
                Toggle("保存密码到钥匙串", isOn: $model.rememberPassword)
                    .font(.caption)
                    .controlSize(.small)
                    .help("勾选后密码保存在 macOS 登录钥匙串，下次启动自动填入；取消勾选会删除已保存的密码。")
                    .accessibilityIdentifier("rememberPasswordToggle")
            }
            .disabled(model.state.isBusy || model.busyLabel != nil)
        }
    }

    // MARK: Actions and connection detail

    private var actionBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                primaryControl
                Spacer(minLength: 4)
                diagnosticsMenu
            }
            if model.state == .connected {
                connectedDetail
            }
            if case .failed(let message) = model.state {
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }
            if model.state == .connecting {
                Text("请在弹出的系统授权框中输入 macOS 管理员密码。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var primaryControl: some View {
        switch model.state {
        case .disconnected, .failed:
            Button {
                model.connect()
            } label: {
                Label("连接 VPN", systemImage: "play.fill")
                    .font(.callout.weight(.medium))
                    .frame(minWidth: 86)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)
            .disabled(model.busyLabel != nil)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("connectButton")
        case .connecting:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("正在连接…").font(.caption.weight(.medium))
                Button("取消") { model.disconnect() }
                    .controlSize(.small)
                    .accessibilityIdentifier("cancelConnectButton")
            }
        case .connected:
            Button(role: .destructive) {
                model.disconnect()
            } label: {
                Label("断开连接", systemImage: "stop.fill")
                    .font(.callout.weight(.medium))
                    .frame(minWidth: 86)
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.regular)
            .accessibilityIdentifier("disconnectButton")
        case .disconnecting:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("正在断开…").font(.caption.weight(.medium))
            }
        }
    }

    private var diagnosticsMenu: some View {
        Menu {
            Button("登录测试（不建隧道）") { model.loginTest() }
            Button("隧道内 ICMP 测试") { model.icmpTest() }
            Divider()
            Button("环境检查 (doctor)") { model.doctor() }
        } label: {
            Label("诊断", systemImage: "stethoscope")
        }
        .controlSize(.small)
        .disabled(model.state.isBusy || model.busyLabel != nil)
        .accessibilityIdentifier("diagnosticsMenu")
    }

    private var connectedDetail: some View {
        HStack(spacing: 5) {
            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            if let iface = model.interfaceName {
                Text(iface).font(.system(.caption2, design: .monospaced))
            }
            if let addr = model.tunnelAddress {
                Text(addr).font(.system(.caption2, design: .monospaced))
            }
            if model.routeCount > 0 {
                Text("\(model.routeCount) 路由").foregroundStyle(.secondary)
            }
            Spacer(minLength: 2)
            if let since = model.connectedAt {
                ElapsedTime(since: since)
            }
        }
        .font(.caption2)
        .padding(.horizontal, 6)
        .padding(.vertical, 4)
        .background(RoundedRectangle(cornerRadius: 6).fill(Color.green.opacity(0.08)))
    }

    // MARK: Log

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Label("运行日志", systemImage: "terminal").font(.subheadline.weight(.semibold))
                Spacer()
                Button("复制") { copyLog() }
                    .buttonStyle(.plain)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Button("清空") { model.clearLog() }
                    .buttonStyle(.plain)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            ScrollViewReader { proxy in
                ScrollView {
                    Text(model.output.isEmpty ? "（无输出）" : model.output)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(5)
                    Color.clear.frame(height: 1).id("logBottom")
                }
                .frame(minHeight: 84, maxHeight: 150)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(Color(nsColor: .textBackgroundColor))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.10))
                )
                .onChange(of: model.output) { _ in
                    withAnimation(.easeOut(duration: 0.15)) {
                        proxy.scrollTo("logBottom", anchor: .bottom)
                    }
                }
            }
        }
    }

    private func copyLog() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(model.output, forType: .string)
    }

    // MARK: Small helpers

    @ViewBuilder
    private func field<Content: View>(_ title: String, @ViewBuilder content: () -> Content)
        -> some View
    {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption2).foregroundStyle(.secondary)
            content()
        }
    }
}

struct SectionCard<Content: View>: View {
    let title: String
    let systemImage: String
    let content: Content

    init(title: String, systemImage: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.systemImage = systemImage
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: systemImage).font(.subheadline.weight(.semibold))
            content
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

struct ElapsedTime: View {
    let since: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let seconds = max(0, Int(context.date.timeIntervalSince(since)))
            Text(
                String(
                    format: "%02d:%02d:%02d", seconds / 3600, (seconds % 3600) / 60, seconds % 60)
            )
            .font(.system(.caption2, design: .monospaced))
            .foregroundStyle(.secondary)
            .accessibilityIdentifier("elapsedTime")
        }
    }
}
