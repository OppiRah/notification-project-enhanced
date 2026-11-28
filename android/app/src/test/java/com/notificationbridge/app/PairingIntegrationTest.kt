package com.notificationbridge.app

import android.content.Context
import org.robolectric.RuntimeEnvironment
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

// The real PairingClient (OkHttp, pinned TLS) against FakePc over actual local TLS sockets.
@RunWith(RobolectricTestRunner::class)
class PairingIntegrationTest {

    private val context: Context = RuntimeEnvironment.getApplication()

    init {
        TestCredentials.wipe(context)
        TestCredentials.install()
    }
    private val pc = FakePc()

    @After
    fun tearDown() {
        pc.close()
        TestCredentials.wipe(context)
    }

    private fun pair(qr: PairingQr = pc.qr()): PairingClient.Result {
        val latch = CountDownLatch(1)
        val result = AtomicReference<PairingClient.Result>()
        PairingClient.pair(context, qr, null, "Test phone") { result.set(it); latch.countDown() }
        assertTrue("pairing did not finish", latch.await(20, TimeUnit.SECONDS))
        return result.get()
    }

    private fun existingPairing(secret: String = "b2xk") {
        TrustedPcStore.savePending(context, TrustedPc(listOf("10.0.0.9"), 7787, "EF".repeat(32), TrustedPcStore.deviceId(context), secret, "Old PC"))
        TrustedPcStore.promotePending(context)
    }

    @Test
    fun `full pairing over TLS saves the PC's secret and pins its certificate`() {
        val result = pair()

        assertTrue(result.toString(), result is PairingClient.Result.Success)
        val saved = TrustedPcStore.load(context)!!
        assertEquals(1, pc.verifiedRequestProofs)
        assertEquals(Base64.getEncoder().encodeToString(pc.issuedSecrets.single()), saved.sharedSecretBase64)
        assertEquals(ProtocolV2.fingerprintHex(pc.fingerprint), saved.certFingerprint)
        assertEquals(listOf("127.0.0.1"), saved.hosts)
        assertEquals("FAKE-PC", saved.pcName)
        assertNull(TrustedPcStore.loadPending(context))
        assertNotNull(pc.devices[saved.deviceId])
    }

    // The QR code says another certificate: TLS fails during the handshake, before any HTTP or
    // WebSocket request (let alone the pairing request) is sent.
    @Test
    fun `a certificate that does not match the QR code is rejected before anything is sent`() {
        val result = pair(pc.qr(fingerprintOverride = ByteArray(32) { 7 }))

        assertTrue(result is PairingClient.Result.Failure)
        assertTrue((result as PairingClient.Result.Failure).reason.contains("does not match the QR code"))
        assertEquals(0, pc.requestCount)
        assertTrue(pc.received.isEmpty())
        assertNull(TrustedPcStore.load(context))
    }

    @Test
    fun `an invalid response proof saves nothing`() {
        pc.corruptResponseProof = true

        val result = pair()

        assertTrue(result is PairingClient.Result.Failure)
        assertNull(TrustedPcStore.load(context))
        assertNull(TrustedPcStore.loadPending(context))
        assertTrue(pc.messagesOfType("PAIR_CONFIRM").isEmpty())
    }

    @Test
    fun `a refused confirmation leaves an existing pairing untouched`() {
        existingPairing()
        pc.rejectConfirm = true

        val result = pair()

        assertTrue(result is PairingClient.Result.Failure)
        assertEquals("b2xk", TrustedPcStore.load(context)!!.sharedSecretBase64)
        assertNull(TrustedPcStore.loadPending(context))
    }

    @Test
    fun `an interrupted confirmation keeps the new credential pending and the old one active`() {
        existingPairing()
        pc.closeInsteadOfComplete = true

        val result = pair()

        assertTrue(result is PairingClient.Result.Failure)
        assertEquals("b2xk", TrustedPcStore.load(context)!!.sharedSecretBase64)
        assertEquals(Base64.getEncoder().encodeToString(pc.issuedSecrets.single()), TrustedPcStore.loadPending(context)!!.sharedSecretBase64)
    }

    @Test
    fun `pairing again replaces the old pairing and keeps the same device id`() {
        existingPairing()
        val deviceId = TrustedPcStore.deviceId(context)

        assertTrue(pair() is PairingClient.Result.Success)

        val saved = TrustedPcStore.load(context)!!
        assertEquals(deviceId, saved.deviceId)
        assertEquals(ProtocolV2.fingerprintHex(pc.fingerprint), saved.certFingerprint)
        assertEquals(deviceId, pc.messagesOfType("PAIR_REQUEST").single().getJSONObject("payload").getString("deviceId"))
    }
}
