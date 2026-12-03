import Foundation
@preconcurrency import NetworkExtension
import OneDotCore

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private var proxyServer: LocalDPIProxyServer?

    // Swift 6.2+ imports NetworkExtension's completion-handler methods as `nonisolated(nonsending)`
    // async methods. The override has to run in its caller's isolation too; a plain (`@concurrent`)
    // override would send the non-Sendable `options` dictionary to another executor.
#if compiler(>=6.2)
    override nonisolated(nonsending) func startTunnel(options: [String: NSObject]? = nil) async throws {
        try await startLocalProxyTunnel()
    }
#else
    override func startTunnel(options: [String: NSObject]? = nil) async throws {
        try await startLocalProxyTunnel()
    }
#endif

    private func startLocalProxyTunnel() async throws {
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration ?? [:]
        let modeRaw = (cfg["mode"] as? String) ?? BypassMode.dpi.rawValue
        let familyRaw = (cfg["family"] as? String) ?? FamilyDNSMode.off.rawValue
        let mode = BypassMode(rawValue: modeRaw) ?? .dpi
        let family = FamilyDNSMode(rawValue: familyRaw) ?? .off

        let server = LocalDPIProxyServer(family: family, fragmentTLS: mode != .doh)
        let boundPort = try await server.start()
        self.proxyServer = server

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "1.1.1.1")
        settings.mtu = 1280

        let ipv4 = NEIPv4Settings(addresses: ["172.16.0.2"], subnetMasks: ["255.255.255.252"])
        settings.ipv4Settings = ipv4

        let dohSettings = NEDNSOverHTTPSSettings(servers: family.serverIPs)
        dohSettings.serverURL = family.dohURL
        settings.dnsSettings = dohSettings

        let proxySettings = NEProxySettings()
        let proxyHost = NEProxyServer(address: "127.0.0.1", port: Int(boundPort))
        proxySettings.httpEnabled = true
        proxySettings.httpServer = proxyHost
        proxySettings.httpsEnabled = true
        proxySettings.httpsServer = proxyHost
        proxySettings.excludeSimpleHostnames = true
        proxySettings.exceptionList = ["127.0.0.1", "localhost", "*.local"]
        settings.proxySettings = proxySettings

        try await setTunnelNetworkSettings(settings)
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        proxyServer?.stop()
        proxyServer = nil
    }
}
