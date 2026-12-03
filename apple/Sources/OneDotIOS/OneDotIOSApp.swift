import Foundation
@preconcurrency import NetworkExtension
import OneDotCore
import SwiftUI

@MainActor
final class IOSTunnelViewModel: ObservableObject {
    @Published var snapshot = StatusSnapshot(systemProxy: true)
    @Published var selectedMode: BypassMode = .warp
    @Published var selectedFamily: FamilyDNSMode = .off {
        didSet {
            // Generated files embed the filter's DNS servers, so they have to be created again.
            if selectedFamily != oldValue {
                warpConfURL = nil
                dnsProfileURL = nil
            }
        }
    }
    @Published var statusNote: String?
    @Published var warpConfURL: URL?
    @Published var warpError: String?
    @Published var isPreparingWARP = false
    @Published var dnsProfileURL: URL?
    @Published var dnsError: String?
    @Published var isCheckingTrace = false
    @Published var traceError: String?

    /// Only builds that embed the packet tunnel extension (signed by a paid team) can run the in-app VPN.
    let tunnelAvailability: InAppTunnelAvailability

    init(tunnelAvailability: InAppTunnelAvailability = .detect()) {
        self.tunnelAvailability = tunnelAvailability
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
        guard case .available(let providerBundleIdentifier) = tunnelAvailability else {
            statusNote = "This build can't run the in-app VPN. Use the WireGuard or DNS profile option below."
            return
        }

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
            proto.providerBundleIdentifier = providerBundleIdentifier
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
            statusNote = "Couldn't start the OneDot VPN (\(error.localizedDescription)). The WireGuard and DNS profile options below work without it."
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
        isCheckingTrace = true
        defer { isCheckingTrace = false }
        do {
            snapshot.trace = try await CloudflareServices.fetchTrace()
            traceError = nil
        } catch {
            traceError = "Couldn't reach 1.1.1.1: \(error.localizedDescription)"
        }
    }

    func prepareWARPConfShare() async {
        isPreparingWARP = true
        warpError = nil
        defer { isPreparingWARP = false }
        do {
            let account = try await loadOrRegisterWARP()
            let url = exportURL(name: "OneDot-WARP", pathExtension: "conf")
            try account.renderWireGuardConf(family: selectedFamily).write(to: url, atomically: true, encoding: .utf8)
            warpConfURL = url
        } catch {
            warpConfURL = nil
            warpError = "Couldn't create the WARP config: \(error.localizedDescription)"
        }
    }

    func prepareMobileConfigShare() {
        dnsError = nil
        let url = exportURL(name: "OneDot-DNS", pathExtension: "mobileconfig")
        do {
            try CloudflareServices.renderMobileConfig(family: selectedFamily).write(to: url, atomically: true, encoding: .utf8)
            dnsProfileURL = url
        } catch {
            dnsProfileURL = nil
            dnsError = "Couldn't create the DNS profile: \(error.localizedDescription)"
        }
    }

    /// The file name is what people see in Files and what WireGuard names the tunnel, so it names the filter.
    private func exportURL(name: String, pathExtension: String) -> URL {
        let fileName = selectedFamily == .off ? name : "\(name)-\(selectedFamily.rawValue)"
        return FileManager.default.temporaryDirectory
            .appendingPathComponent(fileName)
            .appendingPathExtension(pathExtension)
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
            statusNote = "Couldn't turn on encrypted DNS in the app (\(error.localizedDescription)). Install the DNS profile below instead."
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
                    HomeView(vm: vm)
                        .padding(20)
                }
                // The nav bar is hidden, so give the status bar its own backing
                // instead of letting scrolled content run underneath it.
                .safeAreaInset(edge: .top, spacing: 0) {
                    Color.clear
                        .frame(height: 0)
                        .background(.bar)
                }
                .navigationBarHidden(true)
            }
        }
    }
}

struct HomeView: View {
    @ObservedObject var vm: IOSTunnelViewModel

    var body: some View {
        VStack(spacing: 20) {
            switch vm.tunnelAvailability {
            case .available:
                inAppTunnelControls
                familyPicker(caption: "Used by the VPN switch and the options below.")
                sectionTitle("OTHER WAYS TO CONNECT")
                WARPConfigCard(vm: vm)
                DNSProfileCard(vm: vm)
            case .unavailable(let reason):
                HStack {
                    Text("1.1.1.1")
                        .font(.system(size: 30, weight: .black, design: .rounded))
                        .foregroundStyle(.orange)
                    Spacer()
                }
                TunnelUnavailableNotice(reason: reason)
                familyPicker(caption: "Used by both options below.")
                WARPConfigCard(vm: vm)
                DNSProfileCard(vm: vm)
                ConnectionCheckCard(vm: vm)
                if reason == .extensionNotEmbedded {
                    Text("The one-tap VPN switch and Fast DPI Bypass are only in the full OneDot build, which needs a paid Apple Developer Program membership to sign.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
            }
        }
    }

    @ViewBuilder
    private var inAppTunnelControls: some View {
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
            sectionTitle("BYPASS MODE")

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
    }

    private func familyPicker(caption: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("1.1.1.1 for Families")
                .font(.subheadline.weight(.semibold))
            Picker("1.1.1.1 for Families", selection: $vm.selectedFamily) {
                ForEach(FamilyDNSMode.allCases) { fam in
                    Text(fam.title).tag(fam)
                }
            }
            .pickerStyle(.menu)
            .labelsHidden()
            .fixedSize()
            .tint(.orange)
            Text(caption)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    private func sectionTitle(_ title: String) -> some View {
        Text(title)
            .font(.caption2.weight(.bold))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct TunnelUnavailableNotice: View {
    let reason: InAppTunnelAvailability.Reason

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: "info.circle.fill")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.orange)
            Text(message)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var title: String {
        switch reason {
        case .extensionNotEmbedded: "This build has no in-app VPN"
        case .simulator: "The in-app VPN doesn't run in the Simulator"
        }
    }

    private var message: String {
        switch reason {
        case .extensionNotEmbedded:
            "OneDot's VPN switch needs Apple's Network Extension capability, which Apple only gives to paid Apple Developer Program teams, so this free build leaves it out. Both options below put your iPhone on 1.1.1.1 without it."
        case .simulator:
            "Network Extensions only run on a real iPhone. You can still create the WireGuard config and the DNS profile below."
        }
    }
}

struct WARPConfigCard: View {
    @ObservedObject var vm: IOSTunnelViewModel

    var body: some View {
        OptionCard(
            systemImage: "bolt.shield.fill",
            title: "1.1.1.1 with WARP",
            subtitle: "Cloudflare's WARP VPN, run by the free WireGuard app. Encrypts all your traffic, including DNS."
        ) {
            if let url = vm.warpConfURL {
                ShareLink(item: url) {
                    Label("Share to WireGuard…", systemImage: "square.and.arrow.up")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            } else {
                Button {
                    Task { await vm.prepareWARPConfShare() }
                } label: {
                    HStack(spacing: 8) {
                        if vm.isPreparingWARP {
                            ProgressView()
                        }
                        Text(vm.isPreparingWARP ? "Registering with WARP…" : "Create WARP config")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .disabled(vm.isPreparingWARP)
            }

            if let error = vm.warpError {
                ErrorText(message: error)
            }

            StepList(steps: [
                "Get **WireGuard** from the App Store. It's free.",
                "Tap **Create WARP config**. The first time, this registers a free WARP device with Cloudflare.",
                "Tap **Share to WireGuard…** and pick **WireGuard**. If it isn't listed, tap **Save to Files**, then in WireGuard tap **+** → **Create from file or archive**.",
                "Tap **Allow** when iOS asks to add a VPN configuration, then switch the OneDot-WARP tunnel on in WireGuard."
            ])

            Link(destination: URL(string: "https://apps.apple.com/app/wireguard/id1441195209")!) {
                Label("WireGuard on the App Store", systemImage: "arrow.up.forward.app")
                    .font(.footnote.weight(.semibold))
            }
            .tint(.orange)
        }
    }
}

struct DNSProfileCard: View {
    @ObservedObject var vm: IOSTunnelViewModel

    var body: some View {
        OptionCard(
            systemImage: "lock.shield.fill",
            title: "1.1.1.1 Encrypted DNS",
            subtitle: "A settings profile that encrypts every DNS lookup with 1.1.1.1 (DNS over HTTPS). No VPN or extra app needed."
        ) {
            if let url = vm.dnsProfileURL {
                ShareLink(item: url) {
                    Label("Save profile…", systemImage: "square.and.arrow.down")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            } else {
                Button {
                    vm.prepareMobileConfigShare()
                } label: {
                    Text("Create DNS profile")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            }

            if let error = vm.dnsError {
                ErrorText(message: error)
            }

            StepList(steps: [
                "Tap **Create DNS profile**, then **Save profile…** → **Save to Files**.",
                "Open the **Files** app and tap the saved OneDot-DNS file. iOS shows *Profile Downloaded*.",
                "Open **Settings**, tap **Profile Downloaded** (or **General → VPN & Device Management**), then tap **Install** on each screen. It's marked *Not Signed* because it was made on your phone; that's expected.",
                "To turn it off, remove the profile in **Settings → General → VPN & Device Management**."
            ])
        }
    }
}

struct ConnectionCheckCard: View {
    @ObservedObject var vm: IOSTunnelViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Check your connection")
                    .font(.headline)
                Spacer()
                Button {
                    Task { await vm.refreshTrace() }
                } label: {
                    if vm.isCheckingTrace {
                        ProgressView()
                    } else {
                        Label("Check again", systemImage: "arrow.clockwise")
                            .font(.footnote.weight(.semibold))
                    }
                }
                .tint(.orange)
                .disabled(vm.isCheckingTrace)
            }

            if let trace = vm.snapshot.trace {
                row("WARP", value: isWARPOn(trace) ? "On" : "Off", tint: isWARPOn(trace) ? .green : .secondary)
                if !trace.colo.isEmpty {
                    row("Cloudflare edge", value: "\(trace.colo) · \(trace.latencyMs) ms", tint: .primary)
                }
            }

            if let error = vm.traceError {
                ErrorText(message: error)
            }

            Text("WARP shows On while the WireGuard tunnel is connected. The DNS profile doesn't change this; test it on the 1.1.1.1 help page.")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Link(destination: URL(string: "https://one.one.one.one/help")!) {
                Label("Open one.one.one.one/help", systemImage: "safari")
                    .font(.footnote.weight(.semibold))
            }
            .tint(.orange)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private func isWARPOn(_ trace: TraceInfo) -> Bool {
        trace.warpState == "on" || trace.warpState == "plus"
    }

    private func row(_ title: String, value: String, tint: Color) -> some View {
        HStack {
            Text(title)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.footnote.weight(.semibold).monospacedDigit())
                .foregroundStyle(tint)
        }
    }
}

struct OptionCard<Content: View>: View {
    let systemImage: String
    let title: String
    let subtitle: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: systemImage)
                    .font(.title2)
                    .foregroundStyle(.orange)
                    .frame(width: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

struct StepList: View {
    let steps: [LocalizedStringKey]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(steps.indices, id: \.self) { index in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(verbatim: "\(index + 1).")
                        .font(.footnote.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.orange)
                    Text(steps[index])
                        .font(.footnote)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

struct ErrorText: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .font(.footnote)
            .foregroundStyle(.red)
    }
}
