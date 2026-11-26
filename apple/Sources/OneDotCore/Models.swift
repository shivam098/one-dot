import Foundation

public enum BypassMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case warp = "warp"
    case dpi = "dpi"
    case doh = "doh"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .warp: return "1.1.1.1 with WARP"
        case .dpi: return "Fast DPI Bypass + 1.1.1.1"
        case .doh: return "1.1.1.1 Encrypted DNS"
        }
    }

    public var badge: String {
        switch self {
        case .warp: return "WARP"
        case .dpi: return "DPI + DoH"
        case .doh: return "1.1.1.1"
        }
    }

    public var subtitle: String {
        switch self {
        case .warp:
            return "Full Cloudflare WireGuard tunnel. Bypasses DNS, SNI, and IP blocks."
        case .dpi:
            return "Splits TLS SNI packets + Encrypted DoH. Zero VPN speed loss."
        case .doh:
            return "Encrypts DNS queries via 1.1.1.1 HTTPS so ISPs can't snoop or hijack domains."
        }
    }
}

public enum FamilyDNSMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case off = "off"
    case malware = "malware"
    case family = "family"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .off: return "1.1.1.1 (Standard)"
        case .malware: return "1.1.1.2 (Block Malware)"
        case .family: return "1.1.1.3 (Malware + Adult)"
        }
    }

    public var dohURL: URL {
        switch self {
        case .off: return URL(string: "https://cloudflare-dns.com/dns-query")!
        case .malware: return URL(string: "https://security.cloudflare-dns.com/dns-query")!
        case .family: return URL(string: "https://family.cloudflare-dns.com/dns-query")!
        }
    }

    public var serverIPs: [String] {
        switch self {
        case .off: return ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]
        case .malware: return ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"]
        case .family: return ["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"]
        }
    }
}

public struct TraceInfo: Codable, Equatable, Sendable {
    public var publicIP: String
    public var colo: String
    public var country: String
    public var warpState: String
    public var tls: String
    public var latencyMs: Int64

    enum CodingKeys: String, CodingKey {
        case publicIP = "public_ip"
        case colo
        case country
        case warpState = "warp_state"
        case tls
        case latencyMs = "latency_ms"
    }

    public init(
        publicIP: String = "",
        colo: String = "",
        country: String = "",
        warpState: String = "off",
        tls: String = "",
        latencyMs: Int64 = 0
    ) {
        self.publicIP = publicIP
        self.colo = colo
        self.country = country
        self.warpState = warpState
        self.tls = tls
        self.latencyMs = latencyMs
    }
}

public struct StatusSnapshot: Codable, Equatable, Sendable {
    public var state: String
    public var mode: BypassMode
    public var family: FamilyDNSMode
    public var systemProxy: Bool
    public var proxyAddr: String?
    public var dnsAddr: String?
    public var warpEndpoint: String?
    public var warpDeviceID: String?
    public var activeServices: [String]?
    public var bytesUp: Int64
    public var bytesDown: Int64
    public var activeConns: Int64
    public var connectedSince: String?
    public var lastError: String?
    public var trace: TraceInfo?

    enum CodingKeys: String, CodingKey {
        case state
        case mode
        case family
        case systemProxy = "system_proxy"
        case proxyAddr = "proxy_addr"
        case dnsAddr = "dns_addr"
        case warpEndpoint = "warp_endpoint"
        case warpDeviceID = "warp_device_id"
        case activeServices = "active_services"
        case bytesUp = "bytes_up"
        case bytesDown = "bytes_down"
        case activeConns = "active_conns"
        case connectedSince = "connected_since"
        case lastError = "last_error"
        case trace
    }

    public init(
        state: String = "disconnected",
        mode: BypassMode = .warp,
        family: FamilyDNSMode = .off,
        systemProxy: Bool = true,
        proxyAddr: String? = nil,
        dnsAddr: String? = nil,
        warpEndpoint: String? = nil,
        warpDeviceID: String? = nil,
        activeServices: [String]? = nil,
        bytesUp: Int64 = 0,
        bytesDown: Int64 = 0,
        activeConns: Int64 = 0,
        connectedSince: String? = nil,
        lastError: String? = nil,
        trace: TraceInfo? = nil
    ) {
        self.state = state
        self.mode = mode
        self.family = family
        self.systemProxy = systemProxy
        self.proxyAddr = proxyAddr
        self.dnsAddr = dnsAddr
        self.warpEndpoint = warpEndpoint
        self.warpDeviceID = warpDeviceID
        self.activeServices = activeServices
        self.bytesUp = bytesUp
        self.bytesDown = bytesDown
        self.activeConns = activeConns
        self.connectedSince = connectedSince
        self.lastError = lastError
        self.trace = trace
    }

    public var isConnected: Bool { state == "connected" }
    public var isConnecting: Bool { state == "connecting" }
}

public struct WARPAccount: Codable, Equatable, Sendable {
    public var deviceID: String
    public var accessToken: String
    public var privateKey: String
    public var publicKey: String
    public var addressV4: String
    public var addressV6: String
    public var peerPublicKey: String
    public var endpointHost: String
    public var endpointIPv4: String
    public var candidatePorts: [Int]

    public init(
        deviceID: String,
        accessToken: String,
        privateKey: String,
        publicKey: String,
        addressV4: String,
        addressV6: String,
        peerPublicKey: String,
        endpointHost: String,
        endpointIPv4: String,
        candidatePorts: [Int]
    ) {
        self.deviceID = deviceID
        self.accessToken = accessToken
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.addressV4 = addressV4
        self.addressV6 = addressV6
        self.peerPublicKey = peerPublicKey
        self.endpointHost = endpointHost
        self.endpointIPv4 = endpointIPv4
        self.candidatePorts = candidatePorts
    }

    public func renderWireGuardConf(family: FamilyDNSMode = .off) -> String {
        let port = candidatePorts.first(where: { $0 > 0 }) ?? 2408
        let dns = family.serverIPs.prefix(2).joined(separator: ", ")
        var addrs = "\(addressV4)/32"
        if !addressV6.isEmpty {
            addrs += ", \(addressV6)/128"
        }
        return """
        [Interface]
        PrivateKey = \(privateKey)
        Address = \(addrs)
        DNS = \(dns)
        MTU = 1280

        [Peer]
        PublicKey = \(peerPublicKey)
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = \(endpointIPv4):\(port)
        PersistentKeepalive = 25
        """
    }
}
