import AppKit
import SwiftUI

struct ContentView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    gatewayCard
                    accountCard
                    actionBar
                    logCard
                }
                .padding(20)
            }
        }
        .frame(minWidth: 760, minHeight: 600)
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
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .fill(Color.accentColor.opacity(0.14))
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 23, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            }
            .frame(width: 44, height: 44)
            VStack(alignment: .leading, spacing: 2) {
                Text("SVPN").font(.title2.weight(.semibold))
                Text("H3C SSL VPN 客户端 · macOS").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if let busy = model.busyLabel {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(busy).font(.callout).foregroundStyle(.secondary)
                }
            }
            statusBadge
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private var statusBadge: some View {
        HStack(spacing: 6) {
            Circle().fill(statusColor).frame(width: 8, height: 8)
            Text(model.statusTitle).font(.callout.weight(.medium))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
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
            VStack(alignment: .leading, spacing: 12) {
                field("网关地址") {
                    HStack(spacing: 8) {
                        TextField("https://vpn.example.com:4430", text: $model.gateway)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                            .disabled(model.state.isBusy)
                            .accessibilityIdentifier("gatewayField")
                        Button("探测证书") { model.probe() }
                            .disabled(model.state.isBusy || model.busyLabel != nil)
                            .accessibilityIdentifier("probeButton")
                    }
                }
                field("证书 SHA-256（hex 或 base64）") {
                    HStack(spacing: 8) {
                        TextField("64 位十六进制，或 44 字符 base64", text: $model.pin)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.caption, design: .monospaced))
                            .disabled(model.state.isBusy)
                            .accessibilityIdentifier("pinField")
                        Button("网关能力") { model.discover() }
                            .disabled(model.state.isBusy || model.busyLabel != nil)
                            .accessibilityIdentifier("discoverButton")
                    }
                }
                if let fp = model.detectedFingerprint {
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
                        Text("探测到指纹：\(fp)")
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .help(fp)
                        Spacer(minLength: 4)
                        Button("填入指纹") {
                            model.pin = fp
                            model.detectedFingerprint = nil
                        }
                            .controlSize(.small)
                            .accessibilityIdentifier("useFingerprintButton")
                    }
                    .padding(8)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.green.opacity(0.10)))
                }
                if let auth = model.authSummary {
                    Text("认证能力：\(auth)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: Account and routes

    private var accountCard: some View {
        SectionCard(title: "账户与路由", systemImage: "person.badge.key") {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 12) {
                    field("用户名") {
                        TextField("VPN 用户名", text: $model.username)
                            .textFieldStyle(.roundedBorder)
                            .accessibilityIdentifier("usernameField")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    field("密码") {
                        HStack(spacing: 6) {
                            Group {
                                if model.showPassword {
                                    TextField("VPN 密码", text: $model.password)
                                } else {
                                    SecureField("VPN 密码", text: $model.password)
                                }
                            }
                            .textFieldStyle(.roundedBorder)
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
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                HStack(alignment: .top, spacing: 12) {
                    field("额外路由（逗号或换行分隔）") {
                        TextField("例如 172.16.0.0/16", text: $model.routes)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.callout, design: .monospaced))
                            .accessibilityIdentifier("routesField")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    field("MTU") {
                        TextField("1400", text: $model.mtu)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 84)
                            .accessibilityIdentifier("mtuField")
                    }
                }

                Toggle("同时安装网关下发的路由", isOn: $model.gatewayRoutes)
                    .accessibilityIdentifier("gatewayRoutesToggle")

                Text("密码只保存在当前进程内存中，不写入偏好设置或日志。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .disabled(model.state.isBusy || model.busyLabel != nil)
        }
    }

    // MARK: Actions and connection detail

    private var actionBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                primaryControl
                Spacer()
                diagnosticsMenu
            }
            if model.state == .connected {
                connectedDetail
            }
            if case .failed(let message) = model.state {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }
            if model.state == .connecting {
                Text("如系统弹出管理员授权框，请输入 macOS 管理员密码。")
                    .font(.caption)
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
                    .frame(minWidth: 110)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.busyLabel != nil)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("connectButton")
        case .connecting:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在连接…").font(.callout.weight(.medium))
                Button("取消连接") { model.disconnect() }
                    .accessibilityIdentifier("cancelConnectButton")
            }
        case .connected:
            Button(role: .destructive) {
                model.disconnect()
            } label: {
                Label("断开连接", systemImage: "stop.fill")
                    .frame(minWidth: 110)
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.large)
            .accessibilityIdentifier("disconnectButton")
        case .disconnecting:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在断开…").font(.callout.weight(.medium))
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
        .disabled(model.state.isBusy || model.busyLabel != nil)
        .accessibilityIdentifier("diagnosticsMenu")
    }

    private var connectedDetail: some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            if let iface = model.interfaceName {
                Text(iface).font(.system(.callout, design: .monospaced))
            }
            if let addr = model.tunnelAddress {
                Text(addr).font(.system(.callout, design: .monospaced))
            }
            if model.routeCount > 0 {
                Text("\(model.routeCount) 条路由").foregroundStyle(.secondary)
            }
            Spacer()
            if let since = model.connectedAt {
                ElapsedTime(since: since)
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.green.opacity(0.08)))
    }

    // MARK: Log

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Label("运行日志", systemImage: "terminal").font(.headline)
                Spacer()
                Button("复制") { copyLog() }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("清空") { model.clearLog() }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ScrollViewReader { proxy in
                ScrollView {
                    Text(model.output.isEmpty ? "（无输出）" : model.output)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                    Color.clear.frame(height: 1).id("logBottom")
                }
                .frame(minHeight: 150, maxHeight: 240)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color(nsColor: .textBackgroundColor))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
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
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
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
        VStack(alignment: .leading, spacing: 12) {
            Label(title, systemImage: systemImage).font(.headline)
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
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
            .font(.system(.callout, design: .monospaced))
            .foregroundStyle(.secondary)
            .accessibilityIdentifier("elapsedTime")
        }
    }
}

struct MenuBarContent: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.menuStatusLine)
        Divider()
        switch model.state {
        case .connected:
            Button("断开 VPN") { model.disconnect() }
        case .connecting:
            Button("取消连接") { model.disconnect() }
        case .disconnecting:
            Text("正在断开…").foregroundStyle(.secondary)
        case .disconnected, .failed:
            Button("连接 VPN") {
                if !model.connect() { showWindow() }
            }
        }
        Button("打开 SVPN") { showWindow() }
        Divider()
        Button("退出 SVPN") { NSApp.terminate(nil) }
    }

    private func showWindow() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}
