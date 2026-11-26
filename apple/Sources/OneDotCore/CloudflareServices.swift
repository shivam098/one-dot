import CryptoKit
import Foundation

public enum CloudflareServices {
    public static func resolveIPv4(host: String, family: FamilyDNSMode = .off) async throws -> [String] {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if isIPLiteral(trimmed) {
            return [trimmed]
        }
        let primaryIP = family.serverIPs.first ?? "1.1.1.1"
        var comps = URLComponents()
        comps.scheme = "https"
        comps.host = primaryIP
        comps.path = "/dns-query"
        comps.queryItems = [
            URLQueryItem(name: "name", value: trimmed),
            URLQueryItem(name: "type", value: "A")
        ]
        guard let url = comps.url else {
            throw URLError(.badURL)
        }
        var req = URLRequest(url: url, timeoutInterval: 8)
        req.setValue("application/dns-json", forHTTPHeaderField: "Accept")

        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
            throw URLError(.badServerResponse)
        }

        struct DNSResp: Decodable {
            struct Answer: Decodable {
                let type: Int
                let data: String
            }
            let Answer: [Answer]?
        }
        let decoded = try JSONDecoder().decode(DNSResp.self, from: data)
        let ips = (decoded.Answer ?? []).filter { $0.type == 1 }.map(\.data)
        if ips.isEmpty {
            throw URLError(.cannotFindHost)
        }
        return ips
    }

    public static func fetchTrace() async throws -> TraceInfo {
        let start = ContinuousClock.now
        let url = URL(string: "https://1.1.1.1/cdn-cgi/trace")!
        var req = URLRequest(url: url, timeoutInterval: 8)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, _) = try await URLSession.shared.data(for: req)
        let elapsed = start.duration(to: ContinuousClock.now)
        let ms = Int64(elapsed.components.seconds * 1000) + Int64(elapsed.components.attoseconds / 1_000_000_000_000_000)

        let body = String(data: data, encoding: .utf8) ?? ""
        var info = TraceInfo(latencyMs: ms)
        for line in body.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = String(parts[0])
            let val = String(parts[1])
            switch key {
            case "ip": info.publicIP = val
            case "colo": info.colo = val
            case "loc": info.country = val
            case "warp": info.warpState = val
            case "tls": info.tls = val
            default: break
            }
        }
        return info
    }

    public static func registerWARPAccount(modelName: String = "OneDot-Apple") async throws -> WARPAccount {
        let privKey = Curve25519.KeyAgreement.PrivateKey()
        let privB64 = privKey.rawRepresentation.base64EncodedString()
        let pubB64 = privKey.publicKey.rawRepresentation.base64EncodedString()

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        // Cloudflare expects numeric +00:00 offset rather than trailing Z
        let tos = formatter.string(from: Date()).replacingOccurrences(of: "Z", with: "+00:00")
        let serial = (0 ..< 8).map { _ in String(format: "%02x", UInt8.random(in: 0 ... 255)) }.joined()

        struct RegReq: Encodable {
            let key: String
            let install_id: String
            let fcm_token: String
            let tos: String
            let model: String
            let serial_number: String
            let os_version: String
            let key_type: String
            let tunnel_type: String
            let locale: String
        }
        let body = try JSONEncoder().encode(RegReq(
            key: pubB64,
            install_id: "",
            fcm_token: "",
            tos: tos,
            model: modelName,
            serial_number: serial,
            os_version: "",
            key_type: "curve25519",
            tunnel_type: "wireguard",
            locale: "en-US"
        ))

        var req = URLRequest(url: URL(string: "https://api.cloudflareclient.com/v0a4471/reg")!, timeoutInterval: 15)
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        req.setValue("a-6.35-4471", forHTTPHeaderField: "CF-Client-Version")
        req.setValue("WARP for Android", forHTTPHeaderField: "User-Agent")

        let (respData, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
            throw URLError(.badServerResponse)
        }

        struct RegResp: Decodable {
            struct Config: Decodable {
                struct Interface: Decodable {
                    struct Addresses: Decodable {
                        let v4: String
                        let v6: String?
                    }
                    let addresses: Addresses
                }
                struct Peer: Decodable {
                    struct Endpoint: Decodable {
                        let v4: String?
                        let host: String?
                        let ports: [Int]?
                    }
                    let public_key: String
                    let endpoint: Endpoint
                }
                let interface: Interface
                let peers: [Peer]
            }
            let id: String
            let token: String
            let config: Config
        }

        let parsed = try JSONDecoder().decode(RegResp.self, from: respData)
        guard let peer = parsed.config.peers.first else {
            throw URLError(.cannotParseResponse)
        }
        let rawV4 = peer.endpoint.v4 ?? "162.159.192.1:2408"
        let cleanIPv4 = rawV4.split(separator: ":").first.map(String.init) ?? "162.159.192.1"
        let ports = peer.endpoint.ports ?? [2408, 500, 4500, 1701]

        return WARPAccount(
            deviceID: parsed.id,
            accessToken: parsed.token,
            privateKey: privB64,
            publicKey: pubB64,
            addressV4: parsed.config.interface.addresses.v4,
            addressV6: parsed.config.interface.addresses.v6 ?? "",
            peerPublicKey: peer.public_key,
            endpointHost: peer.endpoint.host ?? "\(cleanIPv4):2408",
            endpointIPv4: cleanIPv4,
            candidatePorts: ports
        )
    }

    public static func renderMobileConfig(family: FamilyDNSMode) -> String {
        let ips = family.serverIPs.map { "\t\t\t\t\t<string>\($0)</string>" }.joined(separator: "\n")
        let title = "OneDot — \(family.title)"
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
        \t<key>PayloadContent</key>
        \t<array>
        \t\t<dict>
        \t\t\t<key>DNSSettings</key>
        \t\t\t<dict>
        \t\t\t\t<key>DNSProtocol</key>
        \t\t\t\t<string>HTTPS</string>
        \t\t\t\t<key>ServerAddresses</key>
        \t\t\t\t<array>
        \(ips)
        \t\t\t\t</array>
        \t\t\t\t<key>ServerURL</key>
        \t\t\t\t<string>\(family.dohURL.absoluteString)</string>
        \t\t\t</dict>
        \t\t\t<key>PayloadDescription</key>
        \t\t\t<string>Encrypts system DNS queries over HTTPS using Cloudflare 1.1.1.1</string>
        \t\t\t<key>PayloadDisplayName</key>
        \t\t\t<string>\(title)</string>
        \t\t\t<key>PayloadIdentifier</key>
        \t\t\t<string>io.github.shivam098.onedot.dns.\(family.rawValue)</string>
        \t\t\t<key>PayloadType</key>
        \t\t\t<string>com.apple.dnsSettings.managed</string>
        \t\t\t<key>PayloadUUID</key>
        \t\t\t<string>A1111111-B222-4333-8444-555555555555</string>
        \t\t\t<key>PayloadVersion</key>
        \t\t\t<integer>1</integer>
        \t\t\t<key>ProhibitDisablement</key>
        \t\t\t<false/>
        \t\t</dict>
        \t</array>
        \t<key>PayloadDescription</key>
        \t<string>Configures system-wide Encrypted DNS-over-HTTPS via 1.1.1.1</string>
        \t<key>PayloadDisplayName</key>
        \t<string>\(title)</string>
        \t<key>PayloadIdentifier</key>
        \t<string>io.github.shivam098.onedot.profile.\(family.rawValue)</string>
        \t<key>PayloadRemovalDisallowed</key>
        \t<false/>
        \t<key>PayloadType</key>
        \t<string>Configuration</string>
        \t<key>PayloadUUID</key>
        \t<string>F1111111-E222-4333-8444-666666666666</string>
        \t<key>PayloadVersion</key>
        \t<integer>1</integer>
        </dict>
        </plist>
        """
    }

    private static func isIPLiteral(_ s: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return s.withCString { inet_pton(AF_INET, $0, &v4) == 1 || inet_pton(AF_INET6, $0, &v6) == 1 }
    }
}
