package com.notificationbridge.app

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingQrTest {

    private fun b64u(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private val fp = ByteArray(32) { (200 + it).toByte() }
    private val sid = ByteArray(16) { (100 + it).toByte() }
    private val token = ByteArray(32) { it.toByte() }

    // Exactly what the PC's PairingQrPayload.Build() produces.
    private fun good(name: String = "DESKTOP-1") =
        "nbpair:?v=2&n=$name&h=192.168.1.20,10.0.0.5&p=7787&fp=${b64u(fp)}&s=${b64u(sid)}&t=${b64u(token)}"

    private fun invalidReason(text: String?): String {
        val result = PairingQr.parse(text)
        assertTrue("expected invalid: $text", result is PairingQr.Result.Invalid)
        return (result as PairingQr.Result.Invalid).reason
    }

    private fun replace(key: String, value: String) =
        good().split('&').joinToString("&") { p ->
            val prefix = if (p.startsWith("nbpair:?")) "nbpair:?" else ""
            if (p.removePrefix("nbpair:?").startsWith("$key=")) "$prefix$key=$value" else p
        }

    @Test
    fun `valid payload is parsed`() {
        val qr = (PairingQr.parse(good("Jo%27s%20PC%20%26%20Laptop")) as PairingQr.Result.Valid).qr

        assertEquals("Jo's PC & Laptop", qr.pcName)
        assertEquals(listOf("192.168.1.20", "10.0.0.5"), qr.hosts)
        assertEquals(7787, qr.port)
        assertEquals(fp.toList(), qr.fingerprint.toList())
        assertEquals(sid.toList(), qr.sessionId.toList())
        assertEquals(token.toList(), qr.token.toList())
    }

    @Test
    fun `toString never includes the token`() {
        val qr = (PairingQr.parse(good()) as PairingQr.Result.Valid).qr
        assertFalse(qr.toString().contains(b64u(token)))
    }

    @Test
    fun `unsupported versions are rejected`() {
        assertTrue(invalidReason(good().replace("v=2", "v=1")).contains("unsupported"))
        assertTrue(invalidReason(good().replace("v=2", "v=3")).contains("unsupported"))
    }

    @Test
    fun `malformed payloads are rejected`() {
        assertTrue(invalidReason(null).contains("not a Notification Bridge"))
        assertTrue(invalidReason("https://example.com/?v=2").contains("not a Notification Bridge"))
        assertTrue(invalidReason(good() + "&x=1").contains("unknown field"))
        assertTrue(invalidReason(good() + "&p=1").contains("duplicate field"))
        assertTrue(invalidReason(good().split('&').filterNot { it.startsWith("t=") }.joinToString("&")).contains("missing field"))
        assertTrue(invalidReason(replace("fp", b64u(ByteArray(31)))).contains("fingerprint"))
        assertTrue(invalidReason(replace("s", b64u(ByteArray(15)))).contains("session id"))
        assertTrue(invalidReason(replace("t", b64u(ByteArray(16)))).contains("token"))
        assertTrue(invalidReason(replace("t", "not*base64")).contains("malformed binary"))
        assertTrue(invalidReason(replace("t", b64u(token) + "=")).contains("malformed binary"))
        for (host in listOf("pc.local", "256.1.1.1", "192.168.01.2", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5", "")) {
            assertTrue(host, invalidReason(replace("h", host)).contains("IPv4"))
        }
        for (port in listOf("0", "70000", "+80", "", "80a")) {
            assertTrue(port, invalidReason(replace("p", port)).contains("port"))
        }
        assertTrue(invalidReason(replace("n", "")).contains("PC name"))
        assertTrue(invalidReason(replace("n", "a".repeat(65))).contains("PC name"))
        assertTrue(invalidReason(good() + "x".repeat(1100)).contains("not a Notification Bridge"))
    }
}
