// SVPN - minimal macOS menu-bar/front-end skeleton for the from-scratch svpnctl engine.
// Build: ./scripts/build-macos-app.sh (on macOS 13+, Xcode Command Line Tools).
// This GUI only manages non-secret profile fields and runs probe/discover without privileges.
// Connecting opens Terminal so the password is entered hidden there and piped to `sudo svpnctl`.

import AppKit
import Combine
import SwiftUI

final class Profile: ObservableObject {
    @Published var gateway: String { didSet { save("gateway", gateway) } }
    @Published var pin: String { didSet { save("pin", pin) } }
    @Published var username: String { didSet { save("username", username) } }
    @Published var routes: String { didSet { save("routes", routes) } }
    @Published var gatewayRoutes: Bool { didSet { UserDefaults.standard.set(gatewayRoutes, forKey: "gatewayRoutes") } }
    @Published var mtu: String { didSet { save("mtu", mtu) } }
    @Published var output: String = "Ready. Enter the gateway and its certificate SHA-256, then Probe or Discover."
    @Published var busy: Bool = false

    private func save(_ key: String, _ value: String) { UserDefaults.standard.set(value, forKey: key) }

    init() {
        let d = UserDefaults.standard
        gateway = d.string(forKey: "gateway") ?? "https://vpn.example.com:4430"
        pin = d.string(forKey: "pin") ?? ""
        username = d.string(forKey: "username") ?? ""
        routes = d.string(forKey: "routes") ?? "172.16.0.0/16"
        gatewayRoutes = d.bool(forKey: "gatewayRoutes")
        mtu = d.string(forKey: "mtu") ?? "1400"
    }

    static func resourceURL(_ name: String) -> URL? {
        if let u = Bundle.main.url(forResource: name, withExtension: nil) { return u }
        // Development fallback when running the raw executable from the repository.
        let exe = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let dir = exe.deletingLastPathComponent()
        let candidate = dir.appendingPathComponent(name)
        return FileManager.default.isExecutableFile(atPath: candidate.path) ? candidate : nil
    }

    func runEngine(_ arguments: [String]) {
        guard !busy else { return }
        guard let engine = Profile.resourceURL("svpnctl") else {
            output = "error: svpnctl is missing from the app bundle Resources directory"
            return
        }
        let gateway = self.gateway.trimmingCharacters(in: .whitespacesAndNewlines)
        busy = true
        output = "$ svpnctl " + arguments.map(Self.shellQuote).joined(separator: " ") + "\n"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let p = Process()
            p.executableURL = engine
            var args = [arguments[0], gateway] + Array(arguments.dropFirst())
            if arguments[0] == "discover" {
                args += ["--servercert", self?.pin.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""]
            }
            p.arguments = args
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            var text = ""
            do {
                try p.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                text = String(decoding: data, as: UTF8.self)
                text += "\n[exit \(p.terminationStatus)]\n"
            } catch {
                text = "error: failed to launch svpnctl: \(error.localizedDescription)\n"
            }
            DispatchQueue.main.async {
                if let self = self {
                    self.output += text
                    self.busy = false
                }
            }
        }
    }

    func probe() { runEngine(["probe"]) }
    func discover() {
        let pin = self.pin.trimmingCharacters(in: .whitespacesAndNewlines)
        if pin.isEmpty { output = "Enter the certificate SHA-256 shown by Probe first."; return }
        runEngine(["discover"])
    }

    func connectInTerminal() {
        let gateway = self.gateway.trimmingCharacters(in: .whitespacesAndNewlines)
        let pin = self.pin.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = self.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !gateway.isEmpty, !pin.isEmpty, !user.isEmpty else {
            output = "Gateway, certificate fingerprint and username are required."
            return
        }
        guard let script = Profile.resourceURL("console-connect.sh") else {
            output = "error: console-connect.sh is missing from the bundle Resources directory"
            return
        }
        let args = [gateway, pin, user, routes, gatewayRoutes ? "1" : "0", mtu]
        let line = "#!/bin/zsh\nexec " + Self.shellQuote(script.path) + " " + args.map(Self.shellQuote).joined(separator: " ") + "\n"
        let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("svpn-launch-\(UUID().uuidString).command")
        do {
            try line.write(to: url, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
            NSWorkspace.shared.open(url)
            output = "Opened Terminal. Type your password at the hidden prompt (sudo will also ask for your macOS password if needed).\n"
        } catch {
            output = "error: could not prepare Terminal launcher: \(error.localizedDescription)"
        }
    }

    static func shellQuote(_ s: String) -> String {
        if s.isEmpty { return "''" }
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

struct ContentView: View {
    @ObservedObject var profile: Profile

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("SVPN").font(.largeTitle.bold())
                Text("Experimental H3C iNode-compatible SSL VPN · from-scratch Rust core")
                    .font(.caption).foregroundColor(.secondary)

                GroupBox("Gateway") {
                    VStack(alignment: .leading, spacing: 8) {
                        labeledField("URL", text: $profile.gateway)
                        labeledField("Certificate SHA-256 (hex or base64)", text: $profile.pin)
                        HStack {
                            Button("Probe certificate") { profile.probe() }
                            Button("Discover") { profile.discover() }
                        }.disabled(profile.busy)
                    }.padding(6)
                }

                GroupBox("Account and routes") {
                    VStack(alignment: .leading, spacing: 8) {
                        labeledField("Username", text: $profile.username)
                        labeledField("Routes (comma separated CIDR)", text: $profile.routes)
                        labeledField("MTU (576–1500)", text: $profile.mtu)
                        Toggle("Also install gateway-pushed routes", isOn: $profile.gatewayRoutes)
                        Text("Password is not stored in this app. It is typed hidden in Terminal and piped to sudo svpnctl.")
                            .font(.caption).foregroundColor(.secondary)
                    }.padding(6)
                }

                HStack {
                    Button("Connect in Terminal…") { profile.connectInTerminal() }
                        .keyboardShortcut(.defaultAction)
                    Spacer()
                    if profile.busy { ProgressView().controlSize(.small) }
                }

                GroupBox("Probe / discovery output") {
                    ScrollView {
                        Text(profile.output)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(6)
                    }.frame(minHeight: 160)
                }
            }.padding(18)
        }.frame(minWidth: 600, minHeight: 560)
    }

    @ViewBuilder
    private func labeledField(_ title: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).foregroundColor(.secondary)
            TextField(title, text: text).textFieldStyle(.roundedBorder)
        }
    }
}

struct MenuContent: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Open SVPN window") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Divider()
        Button("Quit SVPN") { NSApp.terminate(nil) }
    }
}

@main
struct SVPNMenuBarApp: App {
    @StateObject private var profile = Profile()

    var body: some Scene {
        WindowGroup("SVPN", id: "main") {
            ContentView(profile: profile)
        }
        MenuBarExtra("SVPN", systemImage: "lock.shield") {
            MenuContent()
        }
    }
}
