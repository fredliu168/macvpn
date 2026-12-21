import AppKit
import Combine
import Darwin
import Foundation
import Security

/// High-level state of the VPN connection owned by the GUI.
enum ConnectionState: Equatable {
    case disconnected
    case connecting
    case connected
    case disconnecting
    case failed(String)

    var isBusy: Bool {
        switch self {
        case .connecting, .connected, .disconnecting:
            return true
        case .disconnected, .failed:
            return false
        }
    }
}

/// Non-secret connection plan, validated before we ask for administrator rights.
struct ConnectPlan {
    let gateway: String
    let pin: String
    let username: String
    let password: String
    let mtu: Int
    let routes: [String]
    let useGatewayRoutes: Bool
}

@MainActor
final class AppModel: ObservableObject {
    // MARK: Persisted, non-secret profile

    @Published var gateway: String { didSet { UserDefaults.standard.set(gateway, forKey: "gateway") } }
    @Published var pin: String { didSet { UserDefaults.standard.set(pin, forKey: "pin") } }
    @Published var username: String { didSet { UserDefaults.standard.set(username, forKey: "username") } }
    @Published var routes: String { didSet { UserDefaults.standard.set(routes, forKey: "routes") } }
    @Published var gatewayRoutes: Bool { didSet { UserDefaults.standard.set(gatewayRoutes, forKey: "gatewayRoutes") } }
    @Published var mtu: String { didSet { UserDefaults.standard.set(mtu, forKey: "mtu") } }

    // MARK: Volatile state (never persisted)

    @Published var password: String = "" {
        didSet {
            guard rememberPassword, !isRestoringPassword else { return }
            schedulePasswordSave()
        }
    }
    /// Opt-in persistence: when true the password is stored in the macOS login Keychain
    /// (never in UserDefaults). Unchecking deletes the saved item.
    @Published var rememberPassword: Bool {
        didSet {
            UserDefaults.standard.set(rememberPassword, forKey: "rememberPassword")
            passwordSaveTask?.cancel()
            if rememberPassword {
                savePasswordToKeychain()
            } else {
                deleteSavedPassword()
            }
        }
    }
    /// Only controls the SecureField visibility in the UI; not persisted.
    @Published var showPassword: Bool = false
    @Published private(set) var state: ConnectionState = .disconnected
    @Published private(set) var interfaceName: String?
    @Published private(set) var tunnelAddress: String?
    @Published private(set) var routeCount: Int = 0
    @Published private(set) var connectedAt: Date?
    @Published private(set) var busyLabel: String?
    @Published var output: String
    @Published var alertMessage: String?
    @Published var detectedFingerprint: String?
    @Published var authSummary: String?

    private var runDirectory: URL?
    private var connectLogURL: URL?
    private var stopURL: URL?
    private var pollTask: Task<Void, Never>?
    private var passwordSaveTask: Task<Void, Never>?
    private var isRestoringPassword = false

    init() {
        let d = UserDefaults.standard
        gateway = d.string(forKey: "gateway") ?? "https://vpn.example.com:4430"
        pin = d.string(forKey: "pin") ?? ""
        username = d.string(forKey: "username") ?? ""
        routes = d.string(forKey: "routes") ?? ""
        if d.object(forKey: "gatewayRoutes") == nil {
            gatewayRoutes = true
        } else {
            gatewayRoutes = d.bool(forKey: "gatewayRoutes")
        }
        mtu = d.string(forKey: "mtu") ?? "1400"
        output = "就绪。填写网关和证书指纹后，可先「探测证书」，再连接 VPN。"
        let savedRemember = d.bool(forKey: "rememberPassword")
        rememberPassword = savedRemember
        if savedRemember, let saved = Self.readPasswordFromKeychain() {
            isRestoringPassword = true
            password = saved
            isRestoringPassword = false
        }
    }

    // MARK: - Optional password storage (macOS Keychain)

    private static let keychainService = "dev.yg.svpn"
    private static let keychainAccount = "vpn-password"

    private static func keychainQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
    }

    private static func readPasswordFromKeychain() -> String? {
        var query = keychainQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func schedulePasswordSave() {
        passwordSaveTask?.cancel()
        passwordSaveTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 300_000_000)
            guard !Task.isCancelled, let self, self.rememberPassword else { return }
            self.savePasswordToKeychain()
        }
    }

    private func flushPasswordToKeychain() {
        passwordSaveTask?.cancel()
        if rememberPassword { savePasswordToKeychain() }
    }

    private func savePasswordToKeychain() {
        guard rememberPassword, !password.isEmpty else { return }
        let query = Self.keychainQuery()
        let data = Data(password.utf8)
        let update: [String: Any] = [kSecValueData as String: data]
        var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrLabel as String] = "SVPN VPN 密码"
            status = SecItemAdd(add as CFDictionary, nil)
        }
        if status != errSecSuccess {
            reportKeychainError("保存密码", status)
        }
    }

    private func deleteSavedPassword() {
        let status = SecItemDelete(Self.keychainQuery() as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            reportKeychainError("删除已保存密码", status)
        }
    }

    private func reportKeychainError(_ action: String, _ status: OSStatus) {
        let detail = (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
        alertMessage = "钥匙串\(action)失败：\(detail)"
        NSLog("SVPN keychain %@ failed: %d %@", action, status, detail)
    }

    // MARK: - Helpers

    static func shellQuote(_ value: String) -> String {
        if value.isEmpty { return "''" }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func bundleEngine() -> URL? {
        if let url = Bundle.main.url(forResource: "svpnctl", withExtension: nil),
            FileManager.default.isExecutableFile(atPath: url.path)
        {
            return url
        }
        // Development fallback when the raw executable is run next to svpnctl.
        let exe = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let candidate = exe.deletingLastPathComponent().appendingPathComponent("svpnctl")
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
        return nil
    }

    private func appendLog(_ text: String) {
        guard !text.isEmpty else { return }
        if !output.isEmpty && !output.hasSuffix("\n") { output += "\n" }
        output += text
        if !output.hasSuffix("\n") { output += "\n" }
    }

    private func appendLogLine(_ line: String) {
        appendLog(line + "\n")
    }

    private func lineValue(_ prefix: String, in text: String) -> String? {
        for raw in text.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix(prefix) {
                return String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    // MARK: - Foreground diagnostics (probe / discover / login-test / icmp-test / doctor)

    /// Runs svpnctl on a background thread and returns (exit status, combined stdout+stderr).
    nonisolated static func capture(executable: URL, arguments: [String], stdin: String? = nil)
        -> (status: Int32, text: String)
    {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        let outPipe = Pipe()
        let inPipe: Pipe? = stdin == nil ? nil : Pipe()
        process.standardOutput = outPipe
        process.standardError = outPipe
        if let inPipe { process.standardInput = inPipe }
        do {
            try process.run()
        } catch {
            return (-1, "error: 无法启动 svpnctl：\(error.localizedDescription)\n")
        }
        if let inPipe, let stdin {
            inPipe.fileHandleForWriting.write(Data(stdin.utf8))
            try? inPipe.fileHandleForWriting.close()
        }
        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        var text = String(decoding: data, as: UTF8.self)
        if !text.isEmpty && !text.hasSuffix("\n") { text += "\n" }
        return (process.terminationStatus, text)
    }

    private func runForeground(
        label: String,
        arguments: [String],
        stdin: String? = nil,
        onSuccess: ((String) -> Void)? = nil
    ) {
        guard state.isBusy == false, busyLabel == nil else { return }
        guard let engine = Self.bundleEngine() else {
            alertMessage = "App 内缺少 svpnctl 引擎，请重新构建 SVPN.app。"
            return
        }
        busyLabel = label
        appendLogLine("$ svpnctl " + arguments.joined(separator: " "))
        Task { [weak self] in
            let result = await Task.detached(priority: .userInitiated) {
                Self.capture(executable: engine, arguments: arguments, stdin: stdin)
            }.value
            guard let self else { return }
            self.busyLabel = nil
            self.appendLog(result.text)
            self.appendLog("[exit \(result.status)]\n")
            if result.status == 0 { onSuccess?(result.text) }
        }
    }

    private var cleanGateway: String { gateway.trimmingCharacters(in: .whitespacesAndNewlines) }

    func probe() {
        guard !state.isBusy, busyLabel == nil else { return }
        let gw = cleanGateway
        guard !gw.isEmpty else {
            alertMessage = "请先填写网关地址。"
            return
        }
        runForeground(label: "正在探测证书…", arguments: ["probe", gw]) { [weak self] text in
            guard let self else { return }
            if let fp = self.lineValue("cert-sha256-hex:", in: text) {
                self.detectedFingerprint = fp
            }
        }
    }

    func discover() {
        guard !state.isBusy, busyLabel == nil else { return }
        let gw = cleanGateway
        let pin = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !gw.isEmpty else { alertMessage = "请先填写网关地址。"; return }
        guard !pin.isEmpty else {
            alertMessage = "请先填写证书 SHA-256 指纹（可点「探测证书」获取）。"
            return
        }
        runForeground(label: "正在查询网关能力…", arguments: ["discover", gw, "--servercert", pin]) {
            [weak self] text in
            guard let self else { return }
            if let auth = self.lineValue("auth:", in: text) {
                self.authSummary = auth
            }
        }
    }

    func loginTest() {
        guard !state.isBusy, busyLabel == nil else { return }
        let gw = cleanGateway
        let pinText = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !gw.isEmpty else { alertMessage = "请先填写网关地址。"; return }
        guard !pinText.isEmpty else { alertMessage = "请先填写证书 SHA-256 指纹。"; return }
        guard !user.isEmpty else { alertMessage = "请先填写用户名。"; return }
        guard !password.isEmpty else { alertMessage = "请先填写 VPN 密码。"; return }
        guard !password.contains(where: { $0.isNewline }) else {
            alertMessage = "密码中不能包含换行符。"
            return
        }
        flushPasswordToKeychain()
        runForeground(
            label: "正在做登录测试…",
            arguments: ["login", gw, "--servercert", pinText, "--username", user, "--password-stdin"],
            stdin: password + "\n"
        ) { [weak self] text in
            if text.contains("login: ok") { self?.showPassword = false }
        }
    }

    func icmpTest() {
        guard !state.isBusy, busyLabel == nil else { return }
        let gw = cleanGateway
        let pinText = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !gw.isEmpty else { alertMessage = "请先填写网关地址。"; return }
        guard !pinText.isEmpty else { alertMessage = "请先填写证书 SHA-256 指纹。"; return }
        guard !user.isEmpty else { alertMessage = "请先填写用户名。"; return }
        guard !password.isEmpty else { alertMessage = "请先填写 VPN 密码。"; return }
        flushPasswordToKeychain()
        runForeground(
            label: "正在做隧道内 ICMP 测试…",
            arguments: [
                "icmp-test", gw, "--servercert", pinText, "--username", user, "--password-stdin",
                "--count", "3",
            ],
            stdin: password + "\n"
        ) { [weak self] text in
            if text.contains("icmp summary:") { self?.showPassword = false }
        }
    }

    func doctor() {
        guard !state.isBusy, busyLabel == nil else { return }
        runForeground(label: "正在做环境检查…", arguments: ["doctor"])
    }

    func clearLog() {
        output = ""
    }

    // MARK: - Route validation

    nonisolated static func isValidIPv4(_ text: String) -> Bool {
        var addr = in_addr()
        return text.withCString { inet_pton(AF_INET, $0, &addr) } == 1
    }

    nonisolated static func isValidCIDR(_ text: String) -> Bool {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else {
            return false
        }
        return isValidIPv4(String(parts[0]))
    }

    nonisolated static func parseRoutes(_ text: String) -> [String]? {
        var result: [String] = []
        let pieces = text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isNewline })
        for piece in pieces {
            let route = String(piece).trimmingCharacters(in: .whitespaces)
            if route.isEmpty { continue }
            guard isValidCIDR(route) else { return nil }
            if !result.contains(route) { result.append(route) }
        }
        return result
    }

    // MARK: - Connecting (root helper via the native macOS authorization dialog)

    /// Validates the form and returns a connection plan. Sets `alertMessage` on failure.
    private func makeConnectPlan() -> ConnectPlan? {
        let gw = cleanGateway
        let pinText = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let mtuText = mtu.trimmingCharacters(in: .whitespacesAndNewlines)
        if gw.isEmpty { alertMessage = "请填写网关地址。"; return nil }
        if pinText.isEmpty {
            alertMessage = "请填写证书 SHA-256 指纹（可先点「探测证书」）。"
            return nil
        }
        if user.isEmpty { alertMessage = "请填写用户名。"; return nil }
        if password.isEmpty { alertMessage = "请填写 VPN 密码（不会保存到磁盘）。"; return nil }
        if password.contains(where: { $0.isNewline }) {
            alertMessage = "密码中不能包含换行符。"
            return nil
        }
        guard let mtuValue = Int(mtuText), (576...1500).contains(mtuValue) else {
            alertMessage = "MTU 需为 576–1500 之间的整数。"
            return nil
        }
        guard let routeList = Self.parseRoutes(routes) else {
            alertMessage = "额外路由格式无效，请使用 CIDR，例如 172.16.0.0/16。"
            return nil
        }
        if routeList.isEmpty && !gatewayRoutes {
            alertMessage = "请填写至少一条额外路由，或打开「同时安装网关下发的路由」。"
            return nil
        }
        return ConnectPlan(
            gateway: gw,
            pin: pinText,
            username: user,
            password: password,
            mtu: mtuValue,
            routes: routeList,
            useGatewayRoutes: gatewayRoutes
        )
    }

    /// Starts a connection. Returns false when validation failed (an alert was set).
    @discardableResult
    func connect() -> Bool {
        guard !state.isBusy, busyLabel == nil else { return false }
        guard let plan = makeConnectPlan() else { return false }
        flushPasswordToKeychain()
        do {
            try launchConnect(plan)
            return true
        } catch {
            state = .failed("无法启动连接：\(error.localizedDescription)")
            alertMessage = "无法启动连接：\(error.localizedDescription)"
            return false
        }
    }

    private func resetConnectionFacts() {
        interfaceName = nil
        tunnelAddress = nil
        routeCount = 0
        connectedAt = nil
    }

    private func launchConnect(_ plan: ConnectPlan) throws {
        let fm = FileManager.default
        let dir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent(
                "svpn-gui-\(getuid())-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try fm.createDirectory(
            at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        guard let engine = Self.bundleEngine() else {
            throw NSError(
                domain: "SVPN", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "App 内缺少 svpnctl 引擎，请重新构建 SVPN.app。"])
        }
        let engineCopy = dir.appendingPathComponent("svpnctl")
        try fm.copyItem(at: engine, to: engineCopy)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: engineCopy.path)

        let passwordURL = dir.appendingPathComponent("password")
        try (plan.password + "\n").write(to: passwordURL, atomically: false, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: passwordURL.path)

        var argv = [
            "connect", plan.gateway, "--servercert", plan.pin, "--username", plan.username,
            "--password-stdin", "--mtu", String(plan.mtu),
        ]
        if plan.useGatewayRoutes { argv.append("--gateway-routes") }
        for route in plan.routes {
            argv.append("--route")
            argv.append(route)
        }
        argv.append(contentsOf: ["--stop-file", dir.appendingPathComponent("stop").path])
        let argsText = argv.map(Self.shellQuote).joined(separator: " ")
        let ownerPID = ProcessInfo.processInfo.processIdentifier
        let lines = [
            "#!/bin/sh",
            "BASE=\(Self.shellQuote(dir.path))",
            "STOP=\"$BASE/stop\"",
            "exec >>\"$BASE/connect.log\" 2>&1",
            "echo \"=== SVPN connect $(date) ===\"",
            "OWNER_PID=\(ownerPID)",
            "\(Self.shellQuote(engineCopy.path)) \(argsText) < \"$BASE/password\" &",
            "VPNPID=$!",
            "SIGNALED=0",
            "GRACE=0",
            "while kill -0 \"$VPNPID\" 2>/dev/null; do",
            "  if [ \"$SIGNALED\" = 0 ] && [ -f \"$STOP\" ]; then",
            "    echo \"[SVPN] disconnect requested (stop file)\"",
            "    SIGNALED=1",
            "    GRACE=0",
            "  fi",
            "  if [ \"$SIGNALED\" = 0 ] && ! kill -0 \"$OWNER_PID\" 2>/dev/null; then",
            "    echo \"[SVPN] UI process exited; requesting disconnect\"",
            "    : > \"$STOP\"",
            "    SIGNALED=1",
            "    GRACE=0",
            "  fi",
            "  if [ \"$SIGNALED\" = 1 ]; then",
            "    GRACE=$((GRACE+1))",
            "    if [ \"$GRACE\" = 16 ]; then",
            "      echo \"[SVPN] graceful stop timed out after 4s; sending SIGINT\"",
            "      kill -INT \"$VPNPID\" 2>/dev/null",
            "    fi",
            "    if [ \"$GRACE\" = 28 ]; then",
            "      echo \"[SVPN] SIGINT not handled; sending SIGTERM\"",
            "      kill -TERM \"$VPNPID\" 2>/dev/null",
            "    fi",
            "    if [ \"$GRACE\" = 40 ]; then",
            "      echo \"[SVPN] SIGTERM not handled; sending SIGKILL\"",
            "      kill -KILL \"$VPNPID\" 2>/dev/null",
            "    fi",
            "  fi",
            "  /bin/sleep 0.25",
            "done",
            "wait \"$VPNPID\"",
            "RC=$?",
            "/bin/rm -f \"$BASE/password\"",
            "echo \"SVPN_GUI_EXIT=$RC\"",
            "exit $RC",
            "",
        ]
        let scriptURL = dir.appendingPathComponent("run.sh")
        try lines.joined(separator: "\n").write(to: scriptURL, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptURL.path)

        let appleScript = """
            with timeout of 86400 seconds
                do shell script "/bin/sh \(scriptURL.path)" with administrator privileges with prompt "SVPN 需要管理员权限来创建 utun 隧道并安装路由。"
            end timeout
            """
        let osa = Process()
        osa.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        osa.arguments = ["-e", appleScript]
        let errPipe = Pipe()
        osa.standardError = errPipe
        osa.standardOutput = FileHandle.nullDevice

        runDirectory = dir
        connectLogURL = dir.appendingPathComponent("connect.log")
        stopURL = dir.appendingPathComponent("stop")
        resetConnectionFacts()
        state = .connecting
        output = ""
        startPolling()

        do {
            try osa.run()
        } catch {
            stopPolling()
            cleanupRunDirectory()
            throw error
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            osa.waitUntilExit()
            let errText = String(decoding: errData, as: UTF8.self)
            DispatchQueue.main.async {
                self?.helperDidFinish(status: osa.terminationStatus, stderr: errText)
            }
        }
    }

    private func startPolling() {
        stopPolling()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 250_000_000)
                guard let self, self.connectLogURL != nil else { break }
                self.readConnectLog()
            }
        }
    }

    private func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    private func readConnectLog() {
        guard let url = connectLogURL else { return }
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return }
        if text != output { output = text }
        guard state == .connecting || state == .connected else { return }
        if let value = lineValue("interface:", in: text), !value.isEmpty {
            interfaceName = value
        }
        if let tunnelIP = lineValue("tunnel ip:", in: text) {
            tunnelAddress = tunnelIP.split(separator: " ").first.map(String.init)
        }
        routeCount = text.split(separator: "\n").filter { $0.hasPrefix("route: ") && $0.contains(" -> ") }.count
        if text.contains("connected; press Ctrl-C to disconnect"), state != .connected {
            state = .connected
            connectedAt = Date()
            busyLabel = nil
            // After a successful login, always go back to the masked SecureField.
            showPassword = false
        }
    }

    private func helperDidFinish(status: Int32, stderr: String) {
        stopPolling()
        readConnectLog()
        let text = output
        let exitCode = lineValue("SVPN_GUI_EXIT=", in: text).flatMap { Int($0) }

        if let exitCode, exitCode == 0 {
            state = .disconnected
        } else if state == .disconnecting {
            state = .disconnected
        } else if Self.looksLikeAuthorizationCancel(stderr) {
            state = .disconnected
            appendLogLine("[SVPN] 已取消管理员授权。")
        } else {
            let message =
                Self.lastErrorLine(in: text)
                ?? (stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? "svpnctl 退出码 \(exitCode ?? Int(status))"
                    : stderr.trimmingCharacters(in: .whitespacesAndNewlines))
            state = .failed(message)
            alertMessage = message
        }
        resetConnectionFacts()
        cleanupRunDirectory()
    }

    nonisolated static func looksLikeAuthorizationCancel(_ text: String) -> Bool {
        let lower = text.lowercased()
        return lower.contains("user canceled") || lower.contains("user cancelled")
            || lower.contains("-128") || text.contains("用户已取消") || text.contains("已取消")
    }

    nonisolated static func lastErrorLine(in text: String) -> String? {
        for raw in text.split(separator: "\n", omittingEmptySubsequences: true).reversed() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("error: ") {
                return String(line.dropFirst("error: ".count))
            }
        }
        return nil
    }

    private func cleanupRunDirectory() {
        if let dir = runDirectory {
            try? FileManager.default.removeItem(at: dir)
        }
        runDirectory = nil
        connectLogURL = nil
        stopURL = nil
    }

    /// An explicit disconnect request (also used while connecting / waiting for authorization).
    func disconnect() {
        guard state == .connected || state == .connecting else { return }
        state = .disconnecting
        if let stopURL {
            try? Data("stop\n".utf8).write(to: stopURL, options: [])
        }
    }

    /// Called just before the app terminates. The root helper also watches our PID, so an
    /// unexpected app exit still tears the tunnel down.
    func prepareForTermination() {
        flushPasswordToKeychain()
        if state == .connected || state == .connecting {
            if let stopURL {
                try? Data("stop\n".utf8).write(to: stopURL, options: [])
            }
        }
        stopPolling()
    }

    // MARK: - Menu-bar presentation

    var statusTitle: String {
        switch state {
        case .disconnected: return "未连接"
        case .connecting: return "正在连接…"
        case .connected: return "已连接"
        case .disconnecting: return "正在断开…"
        case .failed: return "连接失败"
        }
    }

    var menuBarSymbol: String {
        switch state {
        case .connected: return "lock.shield.fill"
        case .connecting, .disconnecting: return "lock.shield"
        case .failed: return "exclamationmark.shield"
        case .disconnected: return "lock.shield"
        }
    }

    var menuStatusLine: String {
        switch state {
        case .connected:
            if let interfaceName, let tunnelAddress {
                return "已连接 · \(interfaceName) · \(tunnelAddress)"
            }
            return "已连接"
        case .failed(let message):
            return "连接失败：\(message)"
        default:
            return statusTitle
        }
    }
}
