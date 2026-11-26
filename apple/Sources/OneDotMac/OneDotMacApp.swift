import AppKit
import OneDotCore
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    var viewModel: MacEngineViewModel?

    func applicationWillTerminate(_ notification: Notification) {
        viewModel?.shutdownSync()
    }
}

@main
struct OneDotMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var vm = MacEngineViewModel()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("OneDot — 1.1.1.1 & WARP", id: "main") {
            MacMainView(vm: vm)
                .frame(minWidth: 410, idealWidth: 420, maxWidth: 460, minHeight: 640, idealHeight: 670)
                .onAppear {
                    appDelegate.viewModel = vm
                }
        }
        .windowResizability(.contentSize)

        MenuBarExtra {
            VStack(alignment: .leading, spacing: 10) {
                Text(vm.snapshot.isConnected ? "Connected (\(vm.selectedMode.badge))" : "Disconnected")
                    .font(.headline)

                if let trace = vm.snapshot.trace, vm.snapshot.isConnected {
                    Text("Edge \(trace.colo) · WARP \(trace.warpState.uppercased()) · \(trace.latencyMs) ms")
                        .font(.caption)
                }

                Divider()

                Button(vm.snapshot.isConnected ? "Disconnect" : "Connect \(vm.selectedMode.badge)") {
                    vm.toggleConnection()
                }

                Menu("Bypass Mode") {
                    ForEach(BypassMode.allCases) { mode in
                        Button {
                            vm.selectMode(mode)
                        } label: {
                            HStack {
                                Text(mode.title)
                                if vm.selectedMode == mode {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                }

                Divider()

                Button("Open OneDot Window") {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "main")
                }

                Button("Quit OneDot") {
                    vm.shutdownSync()
                    NSApplication.shared.terminate(nil)
                }
            }
            .padding(6)
        } label: {
            Image(systemName: vm.snapshot.isConnected ? "lock.shield.fill" : "shield.slash")
        }
    }
}

struct MacMainView: View {
    @ObservedObject var vm: MacEngineViewModel

    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                headerSection
                switchHeroSection
                TelemetrySummaryCard(snapshot: vm.snapshot)
                modePickerSection
                settingsSection
                footerToolsSection
            }
            .padding(22)
        }
        .background(
            LinearGradient(
                colors: [
                    vm.snapshot.isConnected ? Color.orange.opacity(0.10) : Color.secondary.opacity(0.05),
                    Color(NSColor.windowBackgroundColor)
                ],
                startPoint: .top,
                endPoint: .bottom
            )
        )
    }

    private var headerSection: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("1.1.1.1")
                        .font(.system(size: 26, weight: .black, design: .rounded))
                        .foregroundStyle(
                            LinearGradient(
                                colors: [Color(red: 0.98, green: 0.42, blue: 0.16), Color(red: 0.93, green: 0.22, blue: 0.22)],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                    Text(vm.selectedMode.badge)
                        .font(.caption.weight(.bold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.orange.opacity(0.16), in: Capsule())
                        .foregroundStyle(.orange)
                }
                Text("Open-Source Faster & Unrestricted Internet")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task { await vm.refreshStatus(withTrace: true) }
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .help("Verify live Cloudflare edge trace")
        }
    }

    private var switchHeroSection: some View {
        VStack(spacing: 12) {
            GiantOneSwitch(
                isConnected: vm.snapshot.isConnected,
                isConnecting: vm.snapshot.isConnecting,
                mode: vm.selectedMode,
                action: vm.toggleConnection
            )

            Text(statusHeadline)
                .font(.title3.weight(.bold))

            Text(statusSubheadline)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)

            if let msg = vm.bannerMessage {
                Text(msg)
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(.vertical, 8)
    }

    private var modePickerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("BYPASS ENGINE")
                .font(.caption2.weight(.bold))
                .foregroundStyle(.secondary)

            ForEach(BypassMode.allCases) { mode in
                Button {
                    vm.selectMode(mode)
                } label: {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: vm.selectedMode == mode ? "largecircle.fill.circle" : "circle")
                            .foregroundStyle(vm.selectedMode == mode ? .orange : .secondary)
                            .padding(.top, 2)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(mode.title)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                            Text(mode.subtitle)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer()
                    }
                    .padding(10)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(vm.selectedMode == mode ? Color.orange.opacity(0.11) : Color.secondary.opacity(0.06))
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }

    private var settingsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("1.1.1.1 for Families", selection: Binding(
                get: { vm.selectedFamily },
                set: { vm.selectFamily($0) }
            )) {
                ForEach(FamilyDNSMode.allCases) { fam in
                    Text(fam.title).tag(fam)
                }
            }
            .pickerStyle(.menu)

            Toggle("Apply System-Wide across macOS Apps & Browsers", isOn: $vm.systemProxyEnabled)
                .font(.caption)

            if let proxyAddr = vm.snapshot.proxyAddr, vm.snapshot.isConnected {
                Text("Local HTTP/SOCKS5: \(proxyAddr) · UDP DoH: \(vm.snapshot.dnsAddr ?? "—")")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private var footerToolsSection: some View {
        HStack(spacing: 10) {
            Button {
                vm.exportWireGuardConf()
            } label: {
                Label("Export WARP .conf", systemImage: "square.and.arrow.up")
                    .font(.caption)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)

            Button {
                vm.exportMobileConfig()
            } label: {
                Label("DNS .mobileconfig", systemImage: "doc.badge.gearshape")
                    .font(.caption)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
        }
    }

    private var statusHeadline: String {
        if vm.snapshot.isConnecting { return "Connecting…" }
        if vm.snapshot.isConnected { return "Connected" }
        return "Disconnected"
    }

    private var statusSubheadline: String {
        if vm.snapshot.isConnecting {
            return "Negotiating encrypted channel and verifying Cloudflare edge…"
        }
        if vm.snapshot.isConnected {
            switch vm.selectedMode {
            case .warp:
                return "Your Internet traffic is encrypted end-to-end through Cloudflare WARP."
            case .dpi:
                return "ISP DNS & SNI website blocks are bypassed at full native line speed."
            case .doh:
                return "Your DNS queries are encrypted over 1.1.1.1 HTTPS."
            }
        }
        return "Your ISP can inspect SNI domains and block websites."
    }
}
