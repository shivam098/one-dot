package io.github.shivam098.onedot.vpn

import io.github.shivam098.onedot.net.CloudflareClient
import io.github.shivam098.onedot.net.FamilyMode
import io.github.shivam098.onedot.net.TlsClientHelloSplitter
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Loopback HTTP/HTTPS CONNECT proxy that resolves hosts via IP-pinned 1.1.1.1 DoH, protects
 * outbound sockets via VpnService.protect(), and fragments TLS ClientHello SNI packets.
 */
class LocalDpiHttpProxy(
    private val family: FamilyMode,
    private val fragmentTls: Boolean,
    private val protector: (Socket) -> Boolean
) {
    private val running = AtomicBoolean(false)
    private val pool = Executors.newCachedThreadPool()
    private var serverSocket: ServerSocket? = null

    val port: Int
        get() = serverSocket?.localPort ?: 0

    fun start(): Int {
        val srv = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
        serverSocket = srv
        running.set(true)
        pool.execute {
            while (running.get()) {
                try {
                    val client = srv.accept()
                    pool.execute { handleClient(client) }
                } catch (_: Exception) {
                    break
                }
            }
        }
        return srv.localPort
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        pool.shutdownNow()
    }

    private fun handleClient(client: Socket) {
        client.use { c ->
            c.tcpNoDelay = true
            c.soTimeout = 20_000
            val input = BufferedInputStream(c.getInputStream(), 16_384)
            val reqLine = readLine(input) ?: return
            val parts = reqLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()

            val headers = mutableListOf<String>()
            var hostHeader = ""
            while (true) {
                val h = readLine(input) ?: break
                if (h.isEmpty()) break
                headers.add(h)
                if (h.lowercase().startsWith("host:")) {
                    hostHeader = h.substring(5).trim()
                }
            }

            if (method == "CONNECT") {
                val target = parts[1]
                val host = target.substringBefore(":")
                val port = target.substringAfter(":", "443").toIntOrNull() ?: 443
                val ip = CloudflareClient.resolveIpv4(host, family, protector).firstOrNull() ?: return

                val upstream = Socket()
                protector(upstream)
                upstream.tcpNoDelay = true
                upstream.connect(InetSocketAddress(ip, port), 10_000)

                upstream.use { up ->
                    val clientOut = c.getOutputStream()
                    clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(StandardCharsets.ISO_8859_1))
                    clientOut.flush()
                    c.soTimeout = 0

                    val upOut = up.getOutputStream()
                    val t = Thread {
                        try {
                            val first = ByteArray(16_384)
                            val n = input.read(first)
                            if (n > 0) {
                                if (fragmentTls) {
                                    TlsClientHelloSplitter.writeFragmented(upOut, first, n, 2L)
                                } else {
                                    upOut.write(first, 0, n)
                                    upOut.flush()
                                }
                                input.copyTo(upOut)
                            }
                            up.shutdownOutput()
                        } catch (_: Exception) {
                        }
                    }
                    t.start()
                    try {
                        up.getInputStream().copyTo(clientOut)
                        c.shutdownOutput()
                    } catch (_: Exception) {
                    }
                    t.join(2_000)
                }
            } else {
                // Plain HTTP forward
                val rawUrl = parts[1]
                val hostPort = hostHeader.ifBlank {
                    rawUrl.removePrefix("http://").substringBefore("/")
                }
                val host = hostPort.substringBefore(":")
                val port = hostPort.substringAfter(":", "80").toIntOrNull() ?: 80
                val path = if (rawUrl.startsWith("http://")) {
                    "/" + rawUrl.removePrefix("http://").substringAfter("/", "")
                } else {
                    rawUrl
                }
                val ip = CloudflareClient.resolveIpv4(host, family, protector).firstOrNull() ?: return

                val upstream = Socket()
                protector(upstream)
                upstream.tcpNoDelay = true
                upstream.connect(InetSocketAddress(ip, port), 10_000)
                upstream.use { up ->
                    val rebuilt = buildString {
                        append("$method $path HTTP/1.1\r\n")
                        for (h in headers) {
                            if (!h.lowercase().startsWith("proxy-connection:")) {
                                append("$h\r\n")
                            }
                        }
                        append("\r\n")
                    }.toByteArray(StandardCharsets.ISO_8859_1)

                    if (fragmentTls) {
                        TlsClientHelloSplitter.writeFragmented(up.getOutputStream(), rebuilt, rebuilt.size, 2L)
                    } else {
                        up.getOutputStream().write(rebuilt)
                        up.getOutputStream().flush()
                    }
                    up.getInputStream().copyTo(c.getOutputStream())
                }
            }
        }
    }

    private fun readLine(input: BufferedInputStream): String? {
        val baos = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b == -1) return if (baos.size() == 0) null else baos.toString("ISO-8859-1")
            if (b == '\n'.code) {
                val arr = baos.toByteArray()
                val len = if (arr.isNotEmpty() && arr.last() == '\r'.code.toByte()) arr.size - 1 else arr.size
                return String(arr, 0, len, StandardCharsets.ISO_8859_1)
            }
            baos.write(b)
        }
    }
}
