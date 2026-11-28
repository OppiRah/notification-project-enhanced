package com.notificationbridge.app

import android.content.Context
import org.robolectric.RuntimeEnvironment
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

// The real TransportClient (OkHttp, pinned TLS) against FakePc over actual local TLS sockets.
@RunWith(RobolectricTestRunner::class)
class TransportIntegrationTest {

    private val context: Context = RuntimeEnvironment.getApplication()

    init {
        TestCredentials.wipe(context)
        TestCredentials.install()
    }
    private val pc = FakePc()

    @After
    fun tearDown() {
        TransportClient.stop()
        pc.close()
        TestCredentials.wipe(context)
    }

    private fun secret() = ByteArray(32).also { SecureRandom().nextBytes(it) }

    private fun storeActive(k: ByteArray, deviceId: String = "dev-1", version: Int = 2) {
        TrustedPcStore.savePending(context, trusted(k, deviceId, version))
        TrustedPcStore.promotePending(context)
    }

    private fun trusted(k: ByteArray, deviceId: String = "dev-1", version: Int = 2, port: Int = pc.port) = TrustedPc(
        listOf("127.0.0.1"), port, ProtocolV2.fingerprintHex(pc.fingerprint), deviceId,
        Base64.getEncoder().encodeToString(k), "FAKE-PC", version)

    private fun waitFor(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.currentTimeMillis() < deadline)
            Thread.sleep(20)
            // Reconnect delays run on the (paused) main looper: let simulated time pass.
            org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(java.time.Duration.ofMillis(250))
        }
    }

    @Test
    fun `answers the challenge, authenticates and then delivers notifications`() {
        val k = secret()
        pc.devices["dev-1"] = k
        storeActive(k)

        TransportClient.start(context)

        waitFor("CONNECTED") { TransportClient.state == TransportClient.State.CONNECTED }
        assertEquals(1, pc.verifiedAuthProofs)
        TransportClient.send(ProtocolMessages.notificationRemoved("key-1"))
        waitFor("notification") { pc.messagesOfType("NOTIFICATION_REMOVED").isNotEmpty() }
    }

    @Test
    fun `a repeated challenge on one connection gets only one answer`() {
        val k = secret()
        pc.devices["dev-1"] = k
        pc.challengesPerConnection = 2
        storeActive(k)

        TransportClient.start(context)

        waitFor("AUTHENTICATE") { pc.messagesOfType("AUTHENTICATE").isNotEmpty() }
        Thread.sleep(300)
        assertEquals(1, pc.messagesOfType("AUTHENTICATE").size)
    }

    @Test
    fun `a revoked credential requires re-pairing and is not erased`() {
        storeActive(secret()) // the PC does not know this device

        TransportClient.start(context)

        waitFor("REPAIR_REQUIRED") { TransportClient.state == TransportClient.State.REPAIR_REQUIRED }
        assertEquals(TransportLifecycle.RepairReason.UNKNOWN_DEVICE, TransportClient.repairReason)
        assertTrue(TrustedPcStore.load(context) != null)
    }

    @Test
    fun `a stored v1 credential is not used`() {
        storeActive(secret(), version = 1)

        TransportClient.start(context)

        assertEquals(TransportClient.State.REPAIR_REQUIRED, TransportClient.state)
        assertEquals(TransportLifecycle.RepairReason.OUTDATED_PAIRING, TransportClient.repairReason)
        Thread.sleep(300)
        assertEquals(0, pc.requestCount)
    }

    @Test
    fun `an unconfirmed credential the PC accepts is promoted`() {
        val old = secret()
        val new = secret()
        storeActive(old)
        TrustedPcStore.savePending(context, trusted(new))
        pc.devices["dev-1"] = new

        TransportClient.start(context)

        waitFor("CONNECTED") { TransportClient.state == TransportClient.State.CONNECTED }
        waitFor("promotion") { TrustedPcStore.loadPending(context) == null }
        assertEquals(Base64.getEncoder().encodeToString(new), TrustedPcStore.load(context)!!.sharedSecretBase64)
    }

    @Test
    fun `an unconfirmed credential the PC rejects is discarded and the old one is used`() {
        val old = secret()
        storeActive(old)
        TrustedPcStore.savePending(context, trusted(secret()))
        pc.devices["dev-1"] = old

        TransportClient.start(context)

        waitFor("CONNECTED with the old credential") { TransportClient.state == TransportClient.State.CONNECTED }
        assertNull(TrustedPcStore.loadPending(context))
        assertEquals(Base64.getEncoder().encodeToString(old), TrustedPcStore.load(context)!!.sharedSecretBase64)
    }

    // Interrupted re-pairing before the PC activated the new secret (or the process died after
    // saving the pending credential): the PC still knows the device under its old secret, so the
    // pending one gets "invalid proof". The phone must fall back to the old one, not retry forever.
    @Test
    fun `an unconfirmed credential rejected with invalid proof falls back to the still-valid old one`() {
        val old = secret()
        storeActive(old)
        TrustedPcStore.savePending(context, trusted(secret()))
        pc.devices["dev-1"] = old

        TransportClient.start(context)

        waitFor("CONNECTED with the old credential") { TransportClient.state == TransportClient.State.CONNECTED }
        // First the pending credential (rejected), then the old one (accepted).
        assertTrue(pc.messagesOfType("AUTHENTICATE").size >= 2)
        assertEquals(1, pc.verifiedAuthProofs)
        assertNull(TrustedPcStore.loadPending(context))
        assertEquals(Base64.getEncoder().encodeToString(old), TrustedPcStore.load(context)!!.sharedSecretBase64)
    }

    @Test
    fun `an unconfirmed credential the PC does not know at all falls back to the old one`() {
        val old = secret()
        storeActive(old)
        TrustedPcStore.savePending(context, trusted(secret(), deviceId = "never-activated"))
        pc.devices["dev-1"] = old

        TransportClient.start(context)

        waitFor("CONNECTED with the old credential") { TransportClient.state == TransportClient.State.CONNECTED }
        assertNull(TrustedPcStore.loadPending(context))
        assertEquals("dev-1", TrustedPcStore.load(context)!!.deviceId)
    }

    @Test
    fun `a pending credential with no previous pairing is simply dropped when rejected`() {
        TrustedPcStore.savePending(context, trusted(secret()))

        TransportClient.start(context)

        waitFor("NOT_PAIRED") { TransportClient.state == TransportClient.State.NOT_PAIRED && TrustedPcStore.loadPending(context) == null }
        assertNull(TrustedPcStore.load(context))
    }

    private fun closedPort(): Int = java.net.ServerSocket(0).use { it.localPort }

    // Phase 3 retry policy: an unreachable pending PC must not starve the previous pairing, and the
    // outage must not discard the pending credential.
    @Test
    fun `pending PC unreachable - the previous pairing connects and the pending credential is kept`() {
        val old = secret()
        storeActive(old)
        TrustedPcStore.savePending(context, trusted(secret(), port = closedPort()))
        pc.devices["dev-1"] = old

        TransportClient.start(context)

        waitFor("CONNECTED with the previous pairing") { TransportClient.state == TransportClient.State.CONNECTED }
        assertEquals(1, pc.verifiedAuthProofs)
        assertTrue("the pending credential survives an outage", TrustedPcStore.loadPending(context) != null)
        assertEquals(Base64.getEncoder().encodeToString(old), TrustedPcStore.load(context)!!.sharedSecretBase64)
    }

    @Test
    fun `restarting during pending retries keeps both credentials`() {
        storeActive(secret(), port = closedPort())
        TrustedPcStore.savePending(context, trusted(secret(), port = closedPort()))
        TransportClient.start(context)
        waitFor("a few failed attempts") { TransportClient.state == TransportClient.State.DISCONNECTED }

        TransportClient.stop()
        TransportClient.start(context)

        assertTrue(TrustedPcStore.load(context) != null)
        assertTrue(TrustedPcStore.loadPending(context) != null)
    }

    // "trusted device store unavailable" is a temporary PC-side problem, not proof the pending
    // credential is invalid: it must not be discarded.
    @Test
    fun `a non-definitive rejection never discards the pending credential`() {
        TrustedPcStore.savePending(context, trusted(secret()))
        pc.authError = "trusted device store unavailable"

        TransportClient.start(context)

        waitFor("AUTH_REJECTED") { TransportClient.state == TransportClient.State.AUTH_REJECTED }
        assertTrue(TrustedPcStore.loadPending(context) != null)
    }

    @Test
    fun `an undecryptable stored credential requires re-pairing and is not replaced`() {
        storeActive(secret())
        TestCredentials.install(SoftwareKeySource()) // the key that encrypted it is gone

        TransportClient.start(context)

        assertEquals(TransportClient.State.REPAIR_REQUIRED, TransportClient.state)
        assertEquals(TransportLifecycle.RepairReason.INVALID_STORED_CREDENTIAL, TransportClient.repairReason)
        assertTrue(TrustedPcStore.active(context) is TrustedPcStore.Slot.Unavailable)
        assertEquals(0, pc.requestCount)
    }

    private fun storeActive(k: ByteArray, port: Int) {
        TrustedPcStore.savePending(context, trusted(k, port = port))
        TrustedPcStore.promotePending(context)
    }

    @Test
    fun `unpairing while connected removes the phone on the PC and wipes local data`() {
        val k = secret()
        pc.devices["dev-1"] = k
        storeActive(k)
        TransportClient.start(context)
        waitFor("CONNECTED") { TransportClient.state == TransportClient.State.CONNECTED }

        val outcome = unpair()

        assertEquals(TransportClient.UnpairOutcome.REMOVED_ON_PC, outcome)
        assertTrue(pc.devices.isEmpty())
        assertNull(TrustedPcStore.load(context))
        assertEquals(TransportClient.State.NOT_PAIRED, TransportClient.state)
    }

    @Test
    fun `unpairing while offline wipes local data and says the PC still lists the phone`() {
        storeActive(secret())

        val outcome = unpair()

        assertEquals(TransportClient.UnpairOutcome.NOT_CONNECTED, outcome)
        assertNull(TrustedPcStore.load(context))
    }

    private fun unpair(): TransportClient.UnpairOutcome {
        val latch = CountDownLatch(1)
        val result = AtomicReference<TransportClient.UnpairOutcome>()
        TransportClient.unpair(context) { outcome, _ -> result.set(outcome); latch.countDown() }
        assertTrue("unpair did not finish", latch.await(10, TimeUnit.SECONDS))
        return result.get()
    }
}
