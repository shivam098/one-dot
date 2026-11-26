import AppKit
import Foundation
import OneDotCore
import UniformTypeIdentifiers

@MainActor
final class MacEngineViewModel: ObservableObject {
    @Published var snapshot = StatusSnapshot()
    @Published var selectedMode: BypassMode = .warp
    @Published var selectedFamily: FamilyDNSMode = .off
    @Published var systemProxyEnabled: Bool = true
    @Published var bannerMessage: String?

    private let controlBaseURL = URL(string: "http://127.0.0.1:19411")!
    private var engineProcess: Process?
    private var pollTask: Task<Void, Never>?

    init() {
        Task {
            await ensureDaemonRunning()
            await refreshStatus(withTrace: false)
            startPolling()
        }
    }

    func toggleConnection() {
        Task {
            if snapshot.isConnected {
                await disconnect()
            } else {
                await connect()
            }
        }
    }

    func selectMode(_ mode: BypassMode) {
        selectedMode = mode
        if snapshot.isConnected {
            Task { await connect() }
        }
    }

    func selectFamily(_ family: FamilyDNSMode) {
        selectedFamily = family
        if snapshot.isConnected {
            Task { await connect() }
        }
    }

    func connect() async {
        bannerMessage = nil
        snapshot.state = "connecting"
        snapshot.mode = selectedMode
        snapshot.family = selectedFamily

        await ensureDaemonRunning()

        struct ConnectPayload: Encodable {
            let mode: String
            let family: String
            let system_proxy: Bool
            let proxy_port: Int
            let dns_port: Int
        }

        var req = URLRequest(url: controlBaseURL.appendingPathComponent("/v1/connect"), timeoutInterval: 28)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONEncoder().encode(ConnectPayload(
            mode: selectedMode.rawValue,
            family: selectedFamily.rawValue,
            system_proxy: systemProxyEnabled,
            proxy_port: 19412,
            dns_port: 19453
        ))

        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            let decoded = try JSONDecoder().decode(StatusSnapshot.self, from: data)
            snapshot = decoded
            if let http = resp as? HTTPURLResponse, http.statusCode != 200 {
                bannerMessage = decoded.lastError ?? "Connection failed."
            }
        } catch {
            snapshot.state = "error"
            bannerMessage = "Engine connection error: \(error.localizedDescription)"
        }
    }

    func disconnect() async {
        var req = URLRequest(url: controlBaseURL.appendingPathComponent("/v1/disconnect"), timeoutInterval: 8)
        req.httpMethod = "POST"
        if let (data, _) = try? await URLSession.shared.data(for: req),
           let decoded = try? JSONDecoder().decode(StatusSnapshot.self, from: data) {
            snapshot = decoded
        } else {
            snapshot.state = "disconnected"
        }
    }

    func refreshStatus(withTrace: Bool) async {
        var comps = URLComponents(url: controlBaseURL.appendingPathComponent("/v1/status"), resolvingAgainstBaseURL: false)!
        if withTrace {
            comps.queryItems = [URLQueryItem(name: "trace", value: "1")]
        }
        guard let url = comps.url else { return }
        var req = URLRequest(url: url, timeoutInterval: withTrace ? 10 : 3)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        if let (data, _) = try? await URLSession.shared.data(for: req),
           let decoded = try? JSONDecoder().decode(StatusSnapshot.self, from: data) {
            snapshot = decoded
        }
    }

    func exportWireGuardConf() {
        Task {
            await ensureDaemonRunning()
            let url = controlBaseURL.appendingPathComponent("/v1/export/wireguard")
            do {
                let (data, _) = try await URLSession.shared.data(from: url)
                guard let conf = String(data: data, encoding: .utf8), conf.contains("[Interface]") else {
                    bannerMessage = "Failed to export WireGuard profile."
                    return
                }
                saveFile(contents: conf, defaultName: "OneDot-WARP.conf")
            } catch {
                bannerMessage = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    func exportMobileConfig() {
        let xml = CloudflareServices.renderMobileConfig(family: selectedFamily)
        saveFile(contents: xml, defaultName: "OneDot-\(selectedFamily.rawValue).mobileconfig")
    }

    func shutdownSync() {
        pollTask?.cancel()
        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: controlBaseURL.appendingPathComponent("/v1/disconnect"), timeoutInterval: 2)
        req.httpMethod = "POST"
        URLSession.shared.dataTask(with: req) { _, _, _ in
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 2)
        if let proc = engineProcess, proc.isRunning {
            proc.terminate()
        }
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                if snapshot.isConnected {
                    await refreshStatus(withTrace: false)
                }
            }
        }
    }

    private func ensureDaemonRunning() async {
        if await isDaemonHealthy() {
            return
        }
        guard let binURL = locateEngineBinary() else {
            bannerMessage = "Bundled onedot-engine binary not found."
            return
        }
        let proc = Process()
        proc.executableURL = binURL
        proc.arguments = ["serve", "--listen", "127.0.0.1:19411"]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            engineProcess = proc
            for _ in 0 ..< 15 {
                try? await Task.sleep(for: .milliseconds(150))
                if await isDaemonHealthy() {
                    return
                }
            }
        } catch {
            bannerMessage = "Failed to start engine: \(error.localizedDescription)"
        }
    }

    private func isDaemonHealthy() async -> Bool {
        let url = controlBaseURL.appendingPathComponent("/v1/health")
        var req = URLRequest(url: url, timeoutInterval: 1.0)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        guard let (_, resp) = try? await URLSession.shared.data(for: req),
              let http = resp as? HTTPURLResponse else {
            return false
        }
        return http.statusCode == 200
    }

    private func locateEngineBinary() -> URL? {
        let fm = FileManager.default
        if let execURL = Bundle.main.executableURL {
            let helpersURL = execURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("Helpers/onedot-engine")
            if fm.isExecutableFile(atPath: helpersURL.path) {
                return helpersURL
            }
            let siblingURL = execURL.deletingLastPathComponent().appendingPathComponent("onedot-engine")
            if fm.isExecutableFile(atPath: siblingURL.path) {
                return siblingURL
            }
        }
        if let resURL = Bundle.main.resourceURL?.appendingPathComponent("onedot-engine"),
           fm.isExecutableFile(atPath: resURL.path) {
            return resURL
        }
        let devPaths = [
            "/Applications/OneDot.app/Contents/Helpers/onedot-engine",
            URL(fileURLWithPath: fm.currentDirectoryPath).appendingPathComponent("../core-go/bin/onedot-engine").path,
            URL(fileURLWithPath: fm.currentDirectoryPath).appendingPathComponent("core-go/bin/onedot-engine").path
        ]
        for p in devPaths where fm.isExecutableFile(atPath: p) {
            return URL(fileURLWithPath: p)
        }
        return nil
    }

    private func saveFile(contents: String, defaultName: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = defaultName
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try contents.write(to: url, atomically: true, encoding: .utf8)
                bannerMessage = "Saved \(url.lastPathComponent)"
            } catch {
                bannerMessage = "Save failed: \(error.localizedDescription)"
            }
        }
    }
}
