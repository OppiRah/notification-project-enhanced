package com.notificationbridge.app

import java.io.IOException
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportLifecycleTest {

    private val lifecycle = TransportLifecycle(initialBackoffMs = 1_000, maxBackoffMs = 8_000, authRejectedRetryMs = 300_000)
    private val nonce = ByteArray(32) { it.toByte() }

    // Open, receive the PC's challenge and answer it: the state right before AUTH_RESULT.
    private fun connectAndAnswer(): Int {
        val generation = lifecycle.beginConnect()
        lifecycle.onOpen(generation)
        lifecycle.onChallenge(generation, nonce)
        return generation
    }

    private fun connectAndAuthenticate(): Int {
        val generation = connectAndAnswer()
        lifecycle.onAuthResult(generation, success = true, error = null)
        return generation
    }

    @Test
    fun `valid connection answers the challenge, authenticates and may send`() {
        val generation = lifecycle.beginConnect()
        assertEquals(TransportClient.State.CONNECTING, lifecycle.state)

        assertEquals(TransportLifecycle.Action.None, lifecycle.onOpen(generation))
        assertEquals(TransportClient.State.AUTHENTICATING, lifecycle.state)

        val action = lifecycle.onChallenge(generation, nonce)
        assertTrue(action is TransportLifecycle.Action.SendAuthenticate)
        assertArrayEquals(nonce, (action as TransportLifecycle.Action.SendAuthenticate).serverNonce)
        assertFalse(lifecycle.canSend(generation))

        assertEquals(TransportLifecycle.Action.Authenticated, lifecycle.onAuthResult(generation, true, null))
        assertEquals(TransportClient.State.CONNECTED, lifecycle.state)
        assertTrue(lifecycle.canSend(generation))
    }

    @Test
    fun `notifications are blocked until the current connection authenticates`() {
        val generation = lifecycle.beginConnect()
        assertFalse(lifecycle.canSend(generation))
        lifecycle.onOpen(generation)
        assertFalse(lifecycle.canSend(generation))
        lifecycle.onChallenge(generation, nonce)
        assertFalse(lifecycle.canSend(generation))
    }

    @Test
    fun `authentication resets when a new connection starts`() {
        val old = connectAndAuthenticate()
        assertTrue(lifecycle.canSend(old))

        val current = lifecycle.beginConnect()

        assertFalse(lifecycle.canSend(old))
        assertFalse(lifecycle.canSend(current))
    }

    @Test
    fun `only the first challenge of a connection is answered`() {
        val generation = lifecycle.beginConnect()
        lifecycle.onOpen(generation)
        assertTrue(lifecycle.onChallenge(generation, nonce) is TransportLifecycle.Action.SendAuthenticate)

        // A repeated (replayed) challenge on the same connection gets no second proof.
        assertEquals(TransportLifecycle.Action.None, lifecycle.onChallenge(generation, nonce))
        assertEquals(TransportLifecycle.Action.None, lifecycle.onChallenge(generation, ByteArray(32) { 9 }))
    }

    @Test
    fun `a challenge for a superseded connection is ignored`() {
        val old = lifecycle.beginConnect()
        lifecycle.onOpen(old)
        val current = lifecycle.beginConnect()
        lifecycle.onOpen(current)

        assertEquals(TransportLifecycle.Action.None, lifecycle.onChallenge(old, nonce))
        assertTrue(lifecycle.onChallenge(current, nonce) is TransportLifecycle.Action.SendAuthenticate)
    }

    @Test
    fun `a malformed challenge is treated as a broken connection`() {
        val generation = lifecycle.beginConnect()
        lifecycle.onOpen(generation)

        assertTrue(lifecycle.onChallenge(generation, ByteArray(8)) is TransportLifecycle.Action.Reconnect)
        assertFalse(lifecycle.canSend(generation))
    }

    @Test
    fun `AUTH_RESULT without an answered challenge is ignored`() {
        val generation = lifecycle.beginConnect()
        lifecycle.onOpen(generation)

        assertEquals(TransportLifecycle.Action.None, lifecycle.onAuthResult(generation, true, null))
        assertFalse(lifecycle.canSend(generation))
    }

    @Test
    fun `a late AUTH_RESULT from a superseded connection does not authenticate the new one`() {
        val old = connectAndAnswer()
        val current = connectAndAnswer()

        assertEquals(TransportLifecycle.Action.None, lifecycle.onAuthResult(old, true, null))

        assertFalse(lifecycle.canSend(current))
        assertFalse(lifecycle.canSend(old))
        assertEquals(TransportClient.State.AUTHENTICATING, lifecycle.state)
    }

    @Test
    fun `network failures retry with capped exponential backoff`() {
        val delays = (1..5).map {
            val generation = lifecycle.beginConnect()
            (lifecycle.onFailure(generation, IOException("unreachable")) as TransportLifecycle.Action.Reconnect).delayMs
        }

        assertEquals(listOf(1_000L, 2_000L, 4_000L, 8_000L, 8_000L), delays)
        assertEquals(TransportClient.State.DISCONNECTED, lifecycle.state)
    }

    @Test
    fun `backoff resets after a successful authentication`() {
        repeat(3) { lifecycle.onFailure(lifecycle.beginConnect(), IOException()) }
        val generation = connectAndAuthenticate()

        assertEquals(TransportLifecycle.Action.Reconnect(1_000), lifecycle.onFailure(generation, IOException("wifi dropped")))
    }

    @Test
    fun `unknown device requires re-pairing and stops retrying`() {
        val generation = connectAndAnswer()

        val action = lifecycle.onAuthResult(generation, false, "unknown device")

        assertEquals(TransportLifecycle.Action.RepairRequired(TransportLifecycle.RepairReason.UNKNOWN_DEVICE), action)
        assertEquals(TransportClient.State.REPAIR_REQUIRED, lifecycle.state)
        // The PC's close and the socket failure that follow must not schedule a retry.
        assertEquals(TransportLifecycle.Action.None, lifecycle.onClosing(generation, 1008, "authentication failed"))
        assertEquals(TransportLifecycle.Action.None, lifecycle.onFailure(generation, IOException()))
        assertEquals(TransportClient.State.REPAIR_REQUIRED, lifecycle.state)
    }

    @Test
    fun `a v1 credential rejected by the PC requires re-pairing`() {
        val generation = connectAndAnswer()

        assertEquals(
            TransportLifecycle.Action.RepairRequired(TransportLifecycle.RepairReason.OUTDATED_PAIRING),
            lifecycle.onAuthResult(generation, false, "re-pair required"),
        )
    }

    @Test
    fun `a stored v1 credential requires re-pairing without connecting`() {
        assertEquals(
            TransportLifecycle.Action.RepairRequired(TransportLifecycle.RepairReason.OUTDATED_PAIRING),
            lifecycle.requireRepair(TransportLifecycle.RepairReason.OUTDATED_PAIRING),
        )
        assertEquals(TransportClient.State.REPAIR_REQUIRED, lifecycle.state)
    }

    @Test
    fun `other authentication rejections retry slowly, not rapidly`() {
        for (error in listOf("invalid proof", "no challenge", "trusted device store unavailable", null)) {
            val generation = connectAndAnswer()

            assertEquals(TransportLifecycle.Action.Reconnect(300_000), lifecycle.onAuthResult(generation, false, error))
            assertEquals(TransportClient.State.AUTH_REJECTED, lifecycle.state)
            assertEquals(TransportLifecycle.Action.None, lifecycle.onClosing(generation, 1008, "authentication failed"))
        }
    }

    @Test
    fun `revocation by the PC requires re-pairing`() {
        val generation = connectAndAuthenticate()

        val action = lifecycle.onClosing(generation, 1008, "device revoked")

        assertEquals(TransportLifecycle.Action.RepairRequired(TransportLifecycle.RepairReason.REVOKED), action)
        assertFalse(lifecycle.canSend(generation))
        assertEquals(TransportLifecycle.Action.None, lifecycle.onFailure(generation, IOException()))
    }

    @Test
    fun `an ordinary close is a transient failure`() {
        val generation = connectAndAuthenticate()

        assertEquals(TransportLifecycle.Action.Reconnect(1_000), lifecycle.onClosing(generation, 1000, "closing"))
        assertFalse(lifecycle.canSend(generation))
    }

    @Test
    fun `a changed PC certificate requires re-pairing`() {
        val generation = lifecycle.beginConnect()
        val failure = SSLHandshakeException("handshake failed").apply { initCause(TlsTrust.PinMismatchException()) }

        assertEquals(
            TransportLifecycle.Action.RepairRequired(TransportLifecycle.RepairReason.PC_IDENTITY_CHANGED),
            lifecycle.onFailure(generation, failure),
        )
    }

    @Test
    fun `other TLS failures are transient`() {
        val generation = lifecycle.beginConnect()

        assertTrue(lifecycle.onFailure(generation, SSLHandshakeException("connection reset during handshake")) is TransportLifecycle.Action.Reconnect)
    }

    @Test
    fun `unusable stored credential requires re-pairing`() {
        val generation = connectAndAnswer()

        assertEquals(
            TransportLifecycle.Action.RepairRequired(TransportLifecycle.RepairReason.INVALID_STORED_CREDENTIAL),
            lifecycle.onStoredCredentialInvalid(generation),
        )
    }

    @Test
    fun `starting again clears re-pair-required and connects afresh`() {
        val failed = connectAndAnswer()
        lifecycle.onAuthResult(failed, false, "unknown device")

        lifecycle.reset()
        val generation = lifecycle.beginConnect()

        assertNull(lifecycle.repairReason)
        assertEquals(TransportClient.State.CONNECTING, lifecycle.state)
        lifecycle.onOpen(generation)
        assertTrue(lifecycle.onChallenge(generation, nonce) is TransportLifecycle.Action.SendAuthenticate)
    }

    @Test
    fun `stop blocks sending`() {
        val generation = connectAndAuthenticate()

        lifecycle.stop(TransportClient.State.DISCONNECTED)

        assertFalse(lifecycle.canSend(generation))
        assertEquals(TransportLifecycle.Action.None, lifecycle.onFailure(generation, IOException()))
    }
}
