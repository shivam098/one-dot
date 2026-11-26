import Foundation
@preconcurrency import NetworkExtension
import OneDotCore
import SwiftUI

@MainActor
final class IOSTunnelViewModel: ObservableObject {
    @Published var snapshot = StatusSnapshot(systemProxy: true)
    @Published var selectedMode: BypassMode = .warp
    @Published var selectedFamily: FamilyDNSMode = .off
    @Published var statusNote: String?
    @Published var exportedFileURL: URL?

    private let tunnelBundleID = "io.github.shivam098.onedot.ios.tunnel"

    init() {
        Task {
            await refreshTrace()
        }
    }

    func toggle() {
        Task {
            if snapshot.isConnected {
                await disconnect()
            } else {
                await connect()
            }
        }
    }

    func connect() async {
        statusNote = nil
        snapshot.state = "connecting"
        snapshot.mode = selectedMode
        snapshot.family = selectedFamily

        if selectedMode == .doh {
            await enableDNSSettings()
            return
        }

        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            let manager = managers.first ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = tunnelBundleID
            proto.serverAddress = selectedMode == .warp ? "engage.cloudflareclient.com:2408" : "1.1.1.1"

            var providerConfig: [String: Any] = [
                "mode": selectedMode.rawValue,
                "family": selectedFamily.rawValue
            ]

            if selectedMode == .warp {
                let account = try await loadOrRegisterWARP()
                if let encoded = try? JSONEncoder().encode(account),
                   let jsonStr = String(data: encoded, encoding: .utf8) {
                    providerConfig["warp_account_json"] = jsonStr
                }
            }

            proto.providerConfiguration = providerConfig
            manager.protocolConfiguration = proto
            manager.localizedDescription = "OneDot (\(selectedMode.badge))"
            manager.isEnabled = true

            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            try manager.connection.startVPNTunnel()

            snapshot.state = "connected"
            await refreshTrace()
        } catch {
            snapshot.state = "disconnected"
            // Surface transparent fallback when sideloaded without paid NetworkExtension entitlement
            statusNote = "iOS NetworkExtension requires an Apple Developer VPN entitlement (\(error.localizedDescription)). Tap 'Share WARP .conf' or 'Share Encrypted DNS Profile' below to activate immediately on any iPhone."
        }
    }

    func disconnect() async {
        if let managers = try? await NETunnelProviderManager.loadAllFromPreferences() {
            for m in managers {
                m.connection.stopVPNTunnel()
            }
        }
        snapshot.state = "disconnected"
    }

    func refreshTrace() async {
        if let trace = try? await CloudflareServices.fetchTrace() {
            snapshot.trace = trace
        }
    }

    func prepareWARPConfShare() async {
        do {
            let acc = try await loadOrRegisterWARP()
            let conf = acc.renderWireGuardConf(family: selectedFamily)
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("OneDot-WARP.conf")
            try conf.write(to: url, atomically: true, encoding: .utf8)
            exportedFileURL = url
            statusNote = "Generated OneDot-WARP.conf — share to the WireGuard iOS app."
        } catch {
            statusNote = "WARP registration failed: \(error.localizedDescription)"
        }
    }

    func prepareMobileConfigShare() {
        let xml = CloudflareServices.renderMobileConfig(family: selectedFamily)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("OneDot-\(selectedFamily.rawValue).mobileconfig")
        try? xml.write(to: url, atomically: true, encoding: .utf8)
        exportedFileURL = url
        statusNote = "Generated Encrypted DNS profile — save to Files and install in Settings > VPN & Device Management."
    }

    private func enableDNSSettings() async {
        let dnsMgr = NEDNSSettingsManager.shared()
        do {
            try await dnsMgr.loadFromPreferences()
            let dohSettings = NEDNSOverHTTPSSettings(servers: selectedFamily.serverIPs)
            dohSettings.serverURL = selectedFamily.dohURL
            dnsMgr.dnsSettings = dohSettings
            dnsMgr.localizedDescription = "OneDot 1.1.1.1 Encrypted DNS"
            try await dnsMgr.saveToPreferences()
            snapshot.state = "connected"
            await refreshTrace()
        } catch {
            snapshot.state = "disconnected"
            prepareMobileConfigShare()
            statusNote = "Prepared Encrypted DNS .mobileconfig profile (works without paid VPN entitlements)."
        }
    }

    private func loadOrRegisterWARP() async throws -> WARPAccount {
        let key = "onedot.warp.account.v1"
        if let raw = UserDefaults.standard.data(forKey: key),
           let saved = try? JSONDecoder().decode(WARPAccount.self, from: raw) {
            return saved
        }
        let fresh = try await CloudflareServices.registerWARPAccount(modelName: "OneDot-iOS")
        if let raw = try? JSONEncoder().encode(fresh) {
            UserDefaults.standard.set(raw, forKey: key)
        }
        return fresh
    }
}

@main
struct OneDotIOSApp: App {
    @StateObject private var vm = IOSTunnelViewModel()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                ScrollView {
                    VStack(spacing: 20) {
                        HStack {
                            Text("1.1.1.1")
                                .font(.system(size: 30, weight: .black, design: .rounded))
                                .foregroundStyle(.orange)
                            Text(vm.selectedMode.badge)
                                .font(.caption.weight(.bold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(Color.orange.opacity(0.16), in: Capsule())
                                .foregroundStyle(.orange)
                            Spacer()
                            Button {
                                Task { await vm.refreshTrace() }
                            } label: {
                                Image(systemName: "arrow.clockwise")
                            }
                        }

                        GiantOneSwitch(
                            isConnected: vm.snapshot.isConnected,
                            isConnecting: vm.snapshot.isConnecting,
                            mode: vm.selectedMode,
                            action: vm.toggle
                        )
                        .padding(.vertical, 8)

                        Text(vm.snapshot.isConnected ? "Connected" : "Disconnected")
                            .font(.title2.weight(.bold))

                        if let note = vm.statusNote {
                            Text(note)
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .multilineTextAlignment(.center)
                        }

                        TelemetrySummaryCard(snapshot: vm.snapshot)

                        VStack(alignment: .leading, spacing: 10) {
                            Text("BYPASS MODE")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.secondary)

                            ForEach(BypassMode.allCases) { mode in
                                Button {
                                    vm.selectedMode = mode
                                } label: {
                                    HStack {
                                        Image(systemName: vm.selectedMode == mode ? "checkmark.circle.fill" : "circle")
                                            .foregroundStyle(vm.selectedMode == mode ? .orange : .secondary)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(mode.title)
                                                .font(.subheadline.weight(.semibold))
                                                .foregroundStyle(.primary)
                                            Text(mode.subtitle)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                    }
                                    .padding(12)
                                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
                                }
                                .buttonStyle(.plain)
                            }
                        }

                        Picker("1.1.1.1 for Families", selection: $vm.selectedFamily) {
                            ForEach(FamilyDNSMode.allCases) { fam in
                                Text(fam.title).tag(fam)
                            }
                        }
                        .pickerStyle(.segmented)

                        HStack(spacing: 12) {
                            Button {
                                Task { await vm.prepareWARPConfShare() }
                            } label: {
                                Label("Prepare WARP .conf", systemImage: "bolt.shield")
                                    .font(.caption.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)

                            Button {
                                vm.prepareMobileConfigShare()
                            } label: {
                                Label("DNS Profile", systemImage: "lock.doc")
                                    .font(.caption.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                        }

                        if let shareURL = vm.exportedFileURL {
                            ShareLink(item: shareURL) {
                                Label("Share \(shareURL.lastPathComponent)", systemImage: "square.and.arrow.up")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.orange)
                        }
                    }
                    .padding(20)
                }
                .navigationBarHidden(true)
            }
        }
    }
}
