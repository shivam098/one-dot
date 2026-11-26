package io.github.shivam098.onedot.net

import java.io.OutputStream
import java.nio.charset.StandardCharsets

data class SniSpan(
    val start: Int,
    val end: Int,
    val serverName: String
)

object TlsClientHelloSplitter {
    fun findSni(buf: ByteArray, length: Int = buf.size): SniSpan? {
        if (length < 44) return null
        if ((buf[0].toInt() and 0xFF) != 0x16 || (buf[1].toInt() and 0xFF) != 0x03) return null

        val recordLen = ((buf[3].toInt() and 0xFF) shl 8) or (buf[4].toInt() and 0xFF)
        val end = minOf(length, 5 + recordLen)
        var pos = 5
        if (pos + 4 > end || (buf[pos].toInt() and 0xFF) != 0x01) return null

        val hsLen = ((buf[pos + 1].toInt() and 0xFF) shl 16) or
            ((buf[pos + 2].toInt() and 0xFF) shl 8) or
            (buf[pos + 3].toInt() and 0xFF)
        pos += 4
        val hsEnd = minOf(end, pos + hsLen)

        // client_version (2) + random (32)
        pos += 34
        if (pos + 1 > hsEnd) return null
        val sidLen = buf[pos].toInt() and 0xFF
        pos += 1 + sidLen

        if (pos + 2 > hsEnd) return null
        val csLen = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
        pos += 2 + csLen

        if (pos + 1 > hsEnd) return null
        val compLen = buf[pos].toInt() and 0xFF
        pos += 1 + compLen

        if (pos + 2 > hsEnd) return null
        val extTotal = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = minOf(hsEnd, pos + extTotal)

        while (pos + 4 <= extEnd) {
            val extType = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val extLen = ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + extLen > extEnd) break

            if (extType == 0x0000 && extLen >= 5) {
                val listLen = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                var p = pos + 2
                val listEnd = minOf(pos + extLen, p + listLen)
                while (p + 3 <= listEnd) {
                    val nameType = buf[p].toInt() and 0xFF
                    val nameLen = ((buf[p + 1].toInt() and 0xFF) shl 8) or (buf[p + 2].toInt() and 0xFF)
                    p += 3
                    if (p + nameLen > listEnd) break
                    if (nameType == 0x00 && nameLen > 0) {
                        val host = String(buf, p, nameLen, StandardCharsets.UTF_8)
                        return SniSpan(p, p + nameLen, host)
                    }
                    p += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    fun computeSplitOffsets(buf: ByteArray, length: Int = buf.size): List<Int> {
        if (length <= 2) return emptyList()

        findSni(buf, length)?.let { span ->
            val mid = span.start + (span.end - span.start) / 2
            val cuts = mutableListOf<Int>()
            if (span.start > 2) cuts.add(2)
            if (span.start in 3 until length) cuts.add(span.start)
            if (mid > span.start && mid < length) cuts.add(mid)
            return cuts
        }

        val headLen = minOf(length, 512)
        val headStr = String(buf, 0, headLen, StandardCharsets.ISO_8859_1).lowercase()
        val httpPrefixes = listOf("get ", "post ", "head ", "put ", "delete ", "options ", "patch ")
        if (httpPrefixes.any { headStr.startsWith(it) }) {
            val idx = headStr.indexOf("\r\nhost:")
            if (idx >= 0 && idx + 4 < length) {
                return listOf(idx + 4)
            }
        }

        if ((buf[0].toInt() and 0xFF) == 0x16 && length > 5) {
            return listOf(1, 5)
        }
        return emptyList()
    }

    fun writeFragmented(out: OutputStream, buf: ByteArray, length: Int, delayMs: Long = 2L) {
        val cuts = computeSplitOffsets(buf, length)
        if (cuts.isEmpty()) {
            out.write(buf, 0, length)
            out.flush()
            return
        }
        var prev = 0
        for (cut in cuts) {
            if (cut <= prev || cut >= length) continue
            out.write(buf, prev, cut - prev)
            out.flush()
            if (delayMs > 0) {
                try {
                    Thread.sleep(delayMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            prev = cut
        }
        if (prev < length) {
            out.write(buf, prev, length - prev)
            out.flush()
        }
    }
}
