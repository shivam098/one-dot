import Foundation
import Network

/// Lightweight Network.framework local HTTP CONNECT proxy performing DoH resolution + TLS SNI splitting.
/// Used inside the iOS NEPacketTunnelProvider extension for native-speed ISP DPI bypass.
public final class LocalDPIProxyServer: @unchecked Sendable {
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "io.github.shivam098.onedot.dpiproxy", attributes: .concurrent)
    public let family: FamilyDNSMode
    public let fragmentTLS: Bool
    public private(set) var port: UInt16 = 0

    public init(family: FamilyDNSMode = .off, fragmentTLS: Bool = true) {
        self.family = family
        self.fragmentTLS = fragmentTLS
    }

    public func start() async throws -> UInt16 {
        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOpts)
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)

        let ln = try NWListener(using: params)
        self.listener = ln

        return try await withCheckedThrowingContinuation { cont in
            final class ResumeGuard: @unchecked Sendable {
                var resumed = false
                let lock = NSLock()
                func tryResume(_ body: () -> Void) {
                    lock.lock()
                    defer { lock.unlock() }
                    guard !resumed else { return }
                    resumed = true
                    body()
                }
            }
            let once = ResumeGuard()

            ln.newConnectionHandler = { [weak self] conn in
                self?.handleClient(conn)
            }
            ln.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    let boundPort = ln.port?.rawValue ?? 0
                    self?.port = boundPort
                    once.tryResume { cont.resume(returning: boundPort) }
                case .failed(let err):
                    once.tryResume { cont.resume(throwing: err) }
                default:
                    break
                }
            }
            ln.start(queue: queue)
        }
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handleClient(_ client: NWConnection) {
        client.start(queue: queue)
        client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, _, err in
            guard let self, err == nil, let data, !data.isEmpty,
                  let headerText = String(data: data, encoding: .isoLatin1) else {
                client.cancel()
                return
            }
            let firstLine = headerText.components(separatedBy: "\r\n").first ?? ""
            let parts = firstLine.split(separator: " ")
            guard parts.count >= 2, parts[0].uppercased() == "CONNECT" else {
                client.cancel()
                return
            }
            let target = String(parts[1])
            let hostPort = target.split(separator: ":", maxSplits: 1)
            let host = String(hostPort[0])
            let portNum = hostPort.count > 1 ? (UInt16(hostPort[1]) ?? 443) : 443

            Task {
                await self.establishTunnel(client: client, host: host, port: portNum)
            }
        }
    }

    private func establishTunnel(client: NWConnection, host: String, port: UInt16) async {
        let resolvedHost: String
        if let ips = try? await CloudflareServices.resolveIPv4(host: host, family: family), let first = ips.first {
            resolvedHost = first
        } else {
            resolvedHost = host
        }

        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOpts)
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            client.cancel()
            return
        }
        let upstream = NWConnection(host: NWEndpoint.Host(resolvedHost), port: nwPort, using: params)

        upstream.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                let ok = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                client.send(content: ok, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        client.cancel()
                        upstream.cancel()
                        return
                    }
                    self.bridgeFirstClientPacket(client: client, upstream: upstream)
                    self.pump(from: upstream, to: client)
                })
            case .failed, .cancelled:
                client.cancel()
            default:
                break
            }
        }
        upstream.start(queue: queue)
    }

    private func bridgeFirstClientPacket(client: NWConnection, upstream: NWConnection) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                let chunks = self.fragmentTLS ? TLSClientHelloSplitter.splitChunks(data) : [data]
                self.sendChunksSequentially(chunks, index: 0, to: upstream) {
                    if isComplete || err != nil {
                        upstream.cancel()
                    } else {
                        self.pump(from: client, to: upstream)
                    }
                }
            } else {
                upstream.cancel()
            }
        }
    }

    private func sendChunksSequentially(_ chunks: [Data], index: Int, to conn: NWConnection, done: @escaping @Sendable () -> Void) {
        guard index < chunks.count else {
            done()
            return
        }
        conn.send(content: chunks[index], completion: .contentProcessed { [weak self] err in
            guard let self, err == nil else {
                conn.cancel()
                return
            }
            self.queue.asyncAfter(deadline: .now() + .milliseconds(2)) {
                self.sendChunksSequentially(chunks, index: index + 1, to: conn, done: done)
            }
        })
    }

    private func pump(from src: NWConnection, to dst: NWConnection) {
        src.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, err in
            if let data, !data.isEmpty {
                dst.send(content: data, completion: .contentProcessed { [weak self] sendErr in
                    if sendErr != nil || isComplete || err != nil {
                        src.cancel()
                        dst.cancel()
                    } else {
                        self?.pump(from: src, to: dst)
                    }
                })
            } else {
                src.cancel()
                dst.cancel()
            }
        }
    }
}
