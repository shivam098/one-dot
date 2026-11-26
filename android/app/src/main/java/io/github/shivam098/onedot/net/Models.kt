package io.github.shivam098.onedot.net

enum class BypassMode(
    val id: String,
    val title: String,
    val badge: String,
    val subtitle: String
) {
    WARP(
        id = "warp",
        title = "1.1.1.1 with WARP",
        badge = "WARP",
        subtitle = "Full Cloudflare WireGuard tunnel. Bypasses DNS, SNI, and IP blocks."
    ),
    DPI(
        id = "dpi",
        title = "Fast DPI Bypass + 1.1.1.1",
        badge = "DPI + DoH",
        subtitle = "Splits TLS SNI packets + Encrypted DoH. Zero VPN speed loss."
    ),
    DOH(
        id = "doh",
        title = "1.1.1.1 Encrypted DNS",
        badge = "1.1.1.1",
        subtitle = "Encrypts DNS queries via 1.1.1.1 HTTPS so ISPs cannot hijack domains."
    );

    companion object {
        fun fromId(id: String?): BypassMode = entries.firstOrNull { it.id == id } ?: WARP
    }
}

enum class FamilyMode(
    val id: String,
    val title: String,
    val primaryIp: String,
    val secondaryIp: String,
    val sniHost: String,
    val dohPath: String = "/dns-query"
) {
    OFF("off", "1.1.1.1 (Standard)", "1.1.1.1", "1.0.0.1", "cloudflare-dns.com"),
    MALWARE("malware", "1.1.1.2 (Malware)", "1.1.1.2", "1.0.0.2", "security.cloudflare-dns.com"),
    FAMILY("family", "1.1.1.3 (Malware + Adult)", "1.1.1.3", "1.0.0.3", "family.cloudflare-dns.com");

    companion object {
        fun fromId(id: String?): FamilyMode = entries.firstOrNull { it.id == id } ?: OFF
    }
}

data class TraceInfo(
    val publicIp: String = "",
    val colo: String = "",
    val country: String = "",
    val warpState: String = "off",
    val latencyMs: Long = 0L
)

data class WarpAccount(
    val deviceId: String,
    val accessToken: String,
    val privateKey: String,
    val publicKey: String,
    val addressV4: String,
    val addressV6: String,
    val peerPublicKey: String,
    val endpointIpv4: String,
    val candidatePorts: List<Int>
) {
    fun renderWireGuardConf(family: FamilyMode, portOverride: Int? = null): String {
        val port = portOverride ?: candidatePorts.firstOrNull { it > 0 } ?: 2408
        val addrs = buildString {
            append(addressV4.substringBefore("/")).append("/32")
            if (addressV6.isNotBlank()) {
                append(", ").append(addressV6.substringBefore("/")).append("/128")
            }
        }
        return """
            [Interface]
            PrivateKey = $privateKey
            Address = $addrs
            DNS = ${family.primaryIp}, ${family.secondaryIp}
            MTU = 1280

            [Peer]
            PublicKey = $peerPublicKey
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = $endpointIpv4:$port
            PersistentKeepalive = 25
        """.trimIndent() + "\n"
    }
}
