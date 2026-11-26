package io.github.shivam098.onedot

import io.github.shivam098.onedot.net.FamilyMode
import io.github.shivam098.onedot.net.Ipv4UdpPacketCodec
import io.github.shivam098.onedot.net.TlsClientHelloSplitter
import io.github.shivam098.onedot.net.WarpAccount
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class OneDotAndroidTest {

    private fun buildSyntheticClientHello(host: String): ByteArray {
        val hostBytes = host.toByteArray(Charsets.UTF_8)
        val sniPayload = ByteArray(5 + hostBytes.size)
        val listLen = 3 + hostBytes.size
        sniPayload[0] = ((listLen ushr 8) and 0xFF).toByte()
        sniPayload[1] = (listLen and 0xFF).toByte()
        sniPayload[2] = 0x00
        sniPayload[3] = ((hostBytes.size ushr 8) and 0xFF).toByte()
        sniPayload[4] = (hostBytes.size and 0xFF).toByte()
        System.arraycopy(hostBytes, 0, sniPayload, 5, hostBytes.size)

        val extBlock = ByteArray(4 + sniPayload.size)
        extBlock[0] = 0x00
        extBlock[1] = 0x00
        extBlock[2] = ((sniPayload.size ushr 8) and 0xFF).toByte()
        extBlock[3] = (sniPayload.size and 0xFF).toByte()
        System.arraycopy(sniPayload, 0, extBlock, 4, sniPayload.size)

        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03)) // TLS 1.2
        body.write(ByteArray(32)) // random
        body.write(0x00) // session id len
        body.write(byteArrayOf(0x00, 0x02, 0x13, 0x01)) // cipher suite
        body.write(byteArrayOf(0x01, 0x00)) // compression
        body.write(byteArrayOf(((extBlock.size ushr 8) and 0xFF).toByte(), (extBlock.size and 0xFF).toByte()))
        body.write(extBlock)
        val bodyArr = body.toByteArray()

        val hs = ByteArray(4 + bodyArr.size)
        hs[0] = 0x01
        hs[1] = ((bodyArr.size ushr 16) and 0xFF).toByte()
        hs[2] = ((bodyArr.size ushr 8) and 0xFF).toByte()
        hs[3] = (bodyArr.size and 0xFF).toByte()
        System.arraycopy(bodyArr, 0, hs, 4, bodyArr.size)

        val record = ByteArray(5 + hs.size)
        record[0] = 0x16
        record[1] = 0x03
        record[2] = 0x01
        record[3] = ((hs.size ushr 8) and 0xFF).toByte()
        record[4] = (hs.size and 0xFF).toByte()
        System.arraycopy(hs, 0, record, 5, hs.size)
        return record
    }

    @Test
    fun findsAndFragmentsTlsClientHelloSni() {
        val hello = buildSyntheticClientHello("blocked.example.org")
        val span = TlsClientHelloSplitter.findSni(hello)
        assertNotNull(span)
        assertEquals("blocked.example.org", span!!.serverName)

        val cuts = TlsClientHelloSplitter.computeSplitOffsets(hello)
        assertEquals(3, cuts.size)
        assertTrue(cuts.last() > span.start && cuts.last() < span.end)

        val reassembled = ByteArrayOutputStream()
        TlsClientHelloSplitter.writeFragmented(reassembled, hello, hello.size, delayMs = 0L)
        assertArrayEquals(hello, reassembled.toByteArray())
    }

    @Test
    fun roundTripsIpv4UdpDnsPacket() {
        val dnsPayload = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val rawPacket = Ipv4UdpPacketCodec.buildUdpResponse(
            srcIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 1),
            dstIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 2),
            srcPort = 54321,
            dstPort = 53,
            payload = dnsPayload
        )

        val parsed = Ipv4UdpPacketCodec.parseUdpPacket(rawPacket, rawPacket.size)
        assertNotNull(parsed)
        assertEquals(54321, parsed!!.srcPort)
        assertEquals(53, parsed.dstPort)
        assertArrayEquals(dnsPayload, parsed.payload)
    }

    @Test
    fun rendersWireGuardConfigWithValidPort() {
        val acct = WarpAccount(
            deviceId = "dev1",
            accessToken = "tok1",
            privateKey = "privKey=",
            publicKey = "pubKey=",
            addressV4 = "172.16.0.2",
            addressV6 = "2606:4700:110::2",
            peerPublicKey = "peerPubKey=",
            endpointIpv4 = "162.159.192.1",
            candidatePorts = listOf(2408, 500)
        )
        val conf = acct.renderWireGuardConf(FamilyMode.MALWARE)
        assertTrue(conf.contains("DNS = 1.1.1.2, 1.0.0.2"))
        assertTrue(conf.contains("Endpoint = 162.159.192.1:2408"))
    }
}
