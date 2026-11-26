package io.github.shivam098.onedot.net

import com.wireguard.crypto.KeyPair
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Random
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object CloudflareClient {
    private val warpPinnedIps = listOf("104.16.24.84", "104.16.192.82")
    private val tosFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'+00:00'")
        .withZone(ZoneOffset.UTC)

    /**
     * Opens a protected, SNI-fragmented TLS 1.2/1.3 socket directly to [connectIp]:[port]
     * while verifying the certificate for [sniHost].
     */
    private fun openProtectedTlsSocket(
        connectIp: String,
        port: Int,
        sniHost: String,
        protector: ((Socket) -> Boolean)?
    ): SSLSocket {
        val raw = Socket()
        protector?.invoke(raw)
        raw.tcpNoDelay = true
        raw.soTimeout = 10_000
        raw.connect(InetSocketAddress(connectIp, port), 8_000)

        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = factory.createSocket(raw, sniHost, port, true) as SSLSocket
        val params = ssl.sslParameters
        params.serverNames = listOf(SNIHostName(sniHost))
        params.endpointIdentificationAlgorithm = "HTTPS"
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    /**
     * Performs a minimal HTTP/1.1 request over an IP-pinned protected TLS socket.
     */
    private fun executePinnedHttps(
        candidateIps: List<String>,
        sniHost: String,
        method: String,
        pathAndQuery: String,
        headers: Map<String, String>,
        body: ByteArray? = null,
        protector: ((Socket) -> Boolean)? = null
    ): Pair<Int, ByteArray> {
        var lastError: Exception? = null
        for (ip in candidateIps) {
            try {
                openProtectedTlsSocket(ip, 443, sniHost, protector).use { ssl ->
                    val reqHeader = buildString {
                        append("$method $pathAndQuery HTTP/1.1\r\n")
                        append("Host: $sniHost\r\n")
                        append("Connection: close\r\n")
                        if (body != null) {
                            append("Content-Length: ${body.size}\r\n")
                        }
                        for ((k, v) in headers) {
                            append("$k: $v\r\n")
                        }
                        append("\r\n")
                    }.toByteArray(StandardCharsets.UTF_8)

                    val out = ssl.outputStream
                    out.write(reqHeader)
                    if (body != null && body.isNotEmpty()) {
                        out.write(body)
                    }
                    out.flush()

                    val input = BufferedInputStream(ssl.inputStream)
                    val statusLine = readAsciiLine(input) ?: throw IllegalStateException("Empty HTTP response")
                    val statusCode = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0

                    var chunked = false
                    var contentLen = -1
                    while (true) {
                        val line = readAsciiLine(input) ?: break
                        if (line.isEmpty()) break
                        val colon = line.indexOf(':')
                        if (colon > 0) {
                            val k = line.substring(0, colon).trim().lowercase()
                            val v = line.substring(colon + 1).trim().lowercase()
                            if (k == "transfer-encoding" && v.contains("chunked")) chunked = true
                            if (k == "content-length") contentLen = v.toIntOrNull() ?: -1
                        }
                    }

                    val respBytes = if (chunked) {
                        readChunkedBody(input)
                    } else if (contentLen >= 0) {
                        input.readNBytes(contentLen)
                    } else {
                        input.readBytes()
                    }
                    return statusCode to respBytes
                }
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw lastError ?: IllegalStateException("All pinned HTTPS endpoints failed for $sniHost")
    }

    /**
     * Exchanges a raw RFC 8484 DNS wireformat packet over IP-pinned Cloudflare DoH.
     */
    fun exchangeDnsWire(
        wireQuery: ByteArray,
        family: FamilyMode,
        protector: ((Socket) -> Boolean)? = null
    ): ByteArray {
        require(wireQuery.size >= 12) { "DNS query too short" }
        val origId0 = wireQuery[0]
        val origId1 = wireQuery[1]
        val normalized = wireQuery.copyOf()
        normalized[0] = 0
        normalized[1] = 0

        val (code, body) = executePinnedHttps(
            candidateIps = listOf(family.primaryIp, family.secondaryIp),
            sniHost = family.sniHost,
            method = "POST",
            pathAndQuery = family.dohPath,
            headers = mapOf(
                "Content-Type" to "application/dns-message",
                "Accept" to "application/dns-message"
            ),
            body = normalized,
            protector = protector
        )
        if (code != 200 || body.size < 12) {
            throw IllegalStateException("DoH wire HTTP $code")
        }
        body[0] = origId0
        body[1] = origId1
        return body
    }

    /**
     * Resolves an IPv4 host via IP-pinned Cloudflare JSON DoH.
     */
    fun resolveIpv4(
        host: String,
        family: FamilyMode,
        protector: ((Socket) -> Boolean)? = null
    ): List<String> {
        val trimmed = host.trim()
        if (trimmed.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) {
            return listOf(trimmed)
        }
        val encoded = URLEncoder.encode(trimmed, "UTF-8")
        val (code, body) = executePinnedHttps(
            candidateIps = listOf(family.primaryIp, family.secondaryIp),
            sniHost = family.sniHost,
            method = "GET",
            pathAndQuery = "${family.dohPath}?name=$encoded&type=A",
            headers = mapOf("Accept" to "application/dns-json"),
            protector = protector
        )
        if (code != 200) return emptyList()
        val json = JSONObject(String(body, StandardCharsets.UTF_8))
        val answers = json.optJSONArray("Answer") ?: return emptyList()
        val ips = mutableListOf<String>()
        for (i in 0 until answers.length()) {
            val item = answers.optJSONObject(i) ?: continue
            if (item.optInt("type") == 1) {
                val data = item.optString("data")
                if (data.isNotBlank()) ips.add(data)
            }
        }
        return ips
    }

    /**
     * Fetches live Cloudflare edge trace (`1.1.1.1/cdn-cgi/trace`).
     */
    fun fetchTrace(): TraceInfo {
        val start = System.currentTimeMillis()
        val (code, body) = executePinnedHttps(
            candidateIps = listOf("1.1.1.1", "1.0.0.1"),
            sniHost = "one.one.one.one",
            method = "GET",
            pathAndQuery = "/cdn-cgi/trace",
            headers = mapOf("User-Agent" to "OneDot-Android/1.0")
        )
        val latency = System.currentTimeMillis() - start
        if (code != 200) return TraceInfo(latencyMs = latency)
        val map = mutableMapOf<String, String>()
        String(body, StandardCharsets.UTF_8).lineSequence().forEach { line ->
            val idx = line.indexOf('=')
            if (idx > 0) {
                map[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
            }
        }
        return TraceInfo(
            publicIp = map["ip"].orEmpty(),
            colo = map["colo"].orEmpty(),
            country = map["loc"].orEmpty(),
            warpState = map["warp"] ?: "off",
            latencyMs = latency
        )
    }

    /**
     * Registers a fresh Cloudflare WARP Curve25519 device.
     */
    fun registerWarpAccount(): WarpAccount {
        val kp = KeyPair()
        val privB64 = kp.privateKey.toBase64()
        val pubB64 = kp.publicKey.toBase64()

        val serialBytes = ByteArray(8)
        Random().nextBytes(serialBytes)
        val serial = serialBytes.joinToString("") { "%02x".format(it) }

        val reqJson = JSONObject().apply {
            put("key", pubB64)
            put("install_id", "")
            put("fcm_token", "")
            put("tos", tosFormatter.format(Instant.now()))
            put("model", "Android")
            put("serial_number", serial)
            put("os_version", "")
            put("key_type", "curve25519")
            put("tunnel_type", "wireguard")
            put("locale", "en-US")
        }

        val (code, body) = executePinnedHttps(
            candidateIps = warpPinnedIps,
            sniHost = "api.cloudflareclient.com",
            method = "POST",
            pathAndQuery = "/v0a4471/reg",
            headers = mapOf(
                "Content-Type" to "application/json; charset=UTF-8",
                "CF-Client-Version" to "a-6.35-4471",
                "User-Agent" to "WARP for Android"
            ),
            body = reqJson.toString().toByteArray(StandardCharsets.UTF_8)
        )
        if (code != 200) {
            throw IllegalStateException("WARP registration failed (HTTP $code)")
        }

        val root = JSONObject(String(body, StandardCharsets.UTF_8))
        val cfg = root.getJSONObject("config")
        val addrs = cfg.getJSONObject("interface").getJSONObject("addresses")
        val peer = cfg.getJSONArray("peers").getJSONObject(0)
        val endpointObj = peer.getJSONObject("endpoint")
        val v4Host = endpointObj.optString("v4", "162.159.192.1:2408").substringBefore(":")
            .ifBlank { "162.159.192.1" }

        val portsJson = endpointObj.optJSONArray("ports")
        val ports = mutableListOf<Int>()
        if (portsJson != null) {
            for (i in 0 until portsJson.length()) {
                val p = portsJson.optInt(i)
                if (p > 0) ports.add(p)
            }
        }
        if (ports.isEmpty()) {
            ports.addAll(listOf(2408, 500, 4500, 1701))
        }

        return WarpAccount(
            deviceId = root.getString("id"),
            accessToken = root.getString("token"),
            privateKey = privB64,
            publicKey = pubB64,
            addressV4 = addrs.getString("v4"),
            addressV6 = addrs.optString("v6", ""),
            peerPublicKey = peer.getString("public_key"),
            endpointIpv4 = v4Host,
            candidatePorts = ports
        )
    }

    private fun readAsciiLine(input: BufferedInputStream): String? {
        val baos = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (baos.size() == 0) null else baos.toString("ISO-8859-1")
            }
            if (b == '\n'.code) {
                val arr = baos.toByteArray()
                val len = if (arr.isNotEmpty() && arr.last() == '\r'.code.toByte()) arr.size - 1 else arr.size
                return String(arr, 0, len, StandardCharsets.ISO_8859_1)
            }
            baos.write(b)
        }
    }

    private fun readChunkedBody(input: BufferedInputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readAsciiLine(input)?.trim() ?: break
            val chunkSize = sizeLine.substringBefore(';').toIntOrNull(16) ?: break
            if (chunkSize == 0) {
                readAsciiLine(input)
                break
            }
            val chunk = input.readNBytes(chunkSize)
            out.write(chunk)
            readAsciiLine(input)
        }
        return out.toByteArray()
    }
}
