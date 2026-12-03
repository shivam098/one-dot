import Foundation
import Testing
@testable import OneDotCore

@Suite("OneDotCore Tests")
struct OneDotCoreTests {
    @Test("Extracts SNI and splits TLS ClientHello across server_name")
    func clientHelloSplit() {
        let host = Array("restricted.isp-test.example".utf8)
        // Build minimal synthetic TLS 1.2 ClientHello record with SNI extension (0x0000)
        var sniExt: [UInt8] = []
        let nameLen = UInt16(host.count)
        let listLen = nameLen + 3
        let extLen = listLen + 2
        sniExt += [0x00, 0x00] // ext_type = server_name
        sniExt += [UInt8(extLen >> 8), UInt8(extLen & 0xff)]
        sniExt += [UInt8(listLen >> 8), UInt8(listLen & 0xff)]
        sniExt += [0x00] // host_name
        sniExt += [UInt8(nameLen >> 8), UInt8(nameLen & 0xff)]
        sniExt += host

        var body: [UInt8] = [0x03, 0x03] // TLS 1.2
        body += Array(repeating: 0xAB, count: 32) // random
        body += [0x00] // session id len 0
        body += [0x00, 0x02, 0x13, 0x01] // cipher suite TLS_AES_128_GCM_SHA256
        body += [0x01, 0x00] // compression null
        let extTotal = UInt16(sniExt.count)
        body += [UInt8(extTotal >> 8), UInt8(extTotal & 0xff)]
        body += sniExt

        var handshake: [UInt8] = [0x01, 0x00, UInt8(body.count >> 8), UInt8(body.count & 0xff)]
        handshake += body

        var record: [UInt8] = [0x16, 0x03, 0x01, UInt8(handshake.count >> 8), UInt8(handshake.count & 0xff)]
        record += handshake

        let payload = Data(record)
        let span = TLSClientHelloSplitter.findSNI(in: payload)
        #expect(span?.serverName == "restricted.isp-test.example")

        let chunks = TLSClientHelloSplitter.splitChunks(payload)
        #expect(chunks.count == 4)
        let reassembled = chunks.reduce(Data(), +)
        #expect(reassembled == payload)
    }

    @Test("Splits plain HTTP Host header")
    func httpHostSplit() {
        let req = Data("GET / HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n".utf8)
        let chunks = TLSClientHelloSplitter.splitChunks(req)
        #expect(chunks.count == 2)
        #expect(chunks.reduce(Data(), +) == req)
    }

    @Test("Renders valid Apple Encrypted DNS mobileconfig and WireGuard conf")
    func configRenderers() {
        let xml = CloudflareServices.renderMobileConfig(family: .malware)
        #expect(xml.contains("https://security.cloudflare-dns.com/dns-query"))
        #expect(xml.contains("<string>1.1.1.2</string>"))

        let acc = WARPAccount(
            deviceID: "dev1",
            accessToken: "tok",
            privateKey: "PRIVKEY=",
            publicKey: "PUBKEY=",
            addressV4: "172.16.0.2",
            addressV6: "2606:4700::2",
            peerPublicKey: "PEERPUB=",
            endpointHost: "engage.cloudflareclient.com:2408",
            endpointIPv4: "162.159.192.1",
            candidatePorts: [2408, 500]
        )
        let conf = acc.renderWireGuardConf(family: .off)
        #expect(conf.contains("Endpoint = 162.159.192.1:2408"))
        #expect(conf.contains("DNS = 1.1.1.1, 1.0.0.1"))
    }

    @Test("Offers the in-app tunnel only with an embedded packet tunnel extension outside the Simulator")
    func inAppTunnelAvailability() {
        let tunnel: [String: Any] = [
            "CFBundleIdentifier": "io.github.shivam098.onedot.ios.tunnel",
            "NSExtension": ["NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"]
        ]
        let widget: [String: Any] = [
            "CFBundleIdentifier": "io.github.shivam098.onedot.ios.widget",
            "NSExtension": ["NSExtensionPointIdentifier": "com.apple.widgetkit-extension"]
        ]

        // Free Personal Team build: nothing, or no packet tunnel, embedded.
        #expect(InAppTunnelAvailability.evaluate(embeddedExtensionInfo: [], isSimulator: false) == .unavailable(.extensionNotEmbedded))
        #expect(InAppTunnelAvailability.evaluate(embeddedExtensionInfo: [widget], isSimulator: false) == .unavailable(.extensionNotEmbedded))
        // Full build in the Simulator, where Network Extension providers don't run.
        #expect(InAppTunnelAvailability.evaluate(embeddedExtensionInfo: [tunnel], isSimulator: true) == .unavailable(.simulator))
        // Full build on a device: the provider bundle ID comes from the embedded extension.
        #expect(
            InAppTunnelAvailability.evaluate(embeddedExtensionInfo: [widget, tunnel], isSimulator: false)
                == .available(providerBundleIdentifier: "io.github.shivam098.onedot.ios.tunnel")
        )
    }
}
