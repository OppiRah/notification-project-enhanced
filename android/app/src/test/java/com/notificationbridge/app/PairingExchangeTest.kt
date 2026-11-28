package com.notificationbridge.app

import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

// The phone's pairing steps, message by message (org.json needs Robolectric on the JVM).
@RunWith(RobolectricTestRunner::class)
class PairingExchangeTest {

    private val token = ByteArray(32) { 1 }
    private val sid = ByteArray(16) { 2 }
    private val fp = ByteArray(32) { 3 }
    private val k = ByteArray(32) { 4 }
    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)
    private fun b64u(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    private val qr = (PairingQr.parse("nbpair:?v=2&n=PC&h=10.0.0.2&p=7787&fp=${b64u(fp)}&s=${b64u(sid)}&t=${b64u(token)}")
        as PairingQr.Result.Valid).qr

    private fun envelope(type: String, payload: JSONObject, version: Int = 2) =
        JSONObject().put("protocolVersion", version).put("messageType", type).put("payload", payload).toString()

    private fun response(proof: ByteArray? = ProtocolV2.pairResponseProof(token, sid, "dev-1", fp, k), deviceId: String = "dev-1", secret: ByteArray = k) =
        envelope("PAIR_RESPONSE", JSONObject().put("success", true).put("deviceId", deviceId).put("sharedSecret", b64(secret))
            .put("pcName", "Desk").apply { if (proof != null) put("proof", b64(proof)) })

    private fun complete(success: Boolean) = envelope("PAIR_COMPLETE", JSONObject().put("success", success).put("error", "nope"))

    private fun payloadOf(step: PairingExchange.Step) = JSONObject((step as PairingExchange.Step.Send).json).getJSONObject("payload")

    @Test
    fun `request carries the correct token proof over the QR fingerprint`() {
        val request = payloadOf(PairingExchange(qr, "dev-1", "Phone").start())

        assertEquals(b64(sid), request.getString("sessionId"))
        assertEquals("dev-1", request.getString("deviceId"))
        assertEquals(b64(ProtocolV2.pairRequestProof(token, sid, "dev-1", fp)), request.getString("proof"))
    }

    @Test
    fun `a verified response saves the credential as pending before confirming`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start() }

        val steps = exchange.onMessage(response())

        assertEquals(2, steps.size)
        val pending = (steps[0] as PairingExchange.Step.SavePending).pc
        assertEquals(b64(k), pending.sharedSecretBase64)
        assertEquals(ProtocolV2.fingerprintHex(fp), pending.certFingerprint)
        assertEquals(listOf("10.0.0.2"), pending.hosts)
        assertEquals(2, pending.protocolVersion)
        assertEquals("Desk", pending.pcName)
        assertEquals(b64(ProtocolV2.pairConfirmProof(k, "dev-1", sid)), payloadOf(steps[1]).getString("proof"))
        assertEquals(PairingExchange.Phase.CONFIRMING, exchange.phase)
    }

    @Test
    fun `an invalid response proof is a failure and nothing is saved`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start() }

        val steps = exchange.onMessage(response(proof = ByteArray(32)))

        assertEquals(1, steps.size)
        assertTrue((steps[0] as PairingExchange.Step.Fail).reason.contains("could not be verified"))
    }

    @Test
    fun `a success flag without a proof is not enough`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start() }

        assertTrue(exchange.onMessage(response(proof = null)).single() is PairingExchange.Step.Fail)
    }

    @Test
    fun `a response for another device id or with a short secret is rejected`() {
        val a = PairingExchange(qr, "dev-1", "Phone").also { it.start() }
        assertTrue(a.onMessage(response(deviceId = "dev-2")).single() is PairingExchange.Step.Fail)
        val b = PairingExchange(qr, "dev-1", "Phone").also { it.start() }
        assertTrue(b.onMessage(response(secret = ByteArray(16))).single() is PairingExchange.Step.Fail)
    }

    @Test
    fun `PC confirmation promotes the pending credential`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start(); it.onMessage(response()) }

        val steps = exchange.onMessage(complete(true))

        assertEquals(PairingExchange.Step.PromotePending, steps[0])
        assertEquals("Desk", (steps[1] as PairingExchange.Step.Succeeded).pcName)
        assertNull(exchange.onConnectionLost("closed"))
    }

    @Test
    fun `PC refusing the confirmation discards the pending credential`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start(); it.onMessage(response()) }

        val fail = exchange.onMessage(complete(false)).single() as PairingExchange.Step.Fail

        assertTrue(fail.discardPending)
    }

    @Test
    fun `losing the connection after confirming keeps the pending credential for later resolution`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start(); it.onMessage(response()) }

        val fail = exchange.onConnectionLost("reset")!!

        assertFalse(fail.discardPending)
    }

    @Test
    fun `a duplicate response or an early completion is ignored`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start() }
        assertTrue(exchange.onMessage(complete(true)).isEmpty())
        exchange.onMessage(response())

        assertTrue(exchange.onMessage(response()).isEmpty())
    }

    @Test
    fun `protocol v1 and unrelated messages are ignored`() {
        val exchange = PairingExchange(qr, "dev-1", "Phone").also { it.start() }

        assertTrue(exchange.onMessage(envelope("PAIR_RESPONSE", JSONObject().put("success", true), version = 1)).isEmpty())
        assertTrue(exchange.onMessage(envelope("AUTH_CHALLENGE", JSONObject().put("nonce", b64(ByteArray(32))))).isEmpty())
        assertTrue(exchange.onMessage("not json").isEmpty())
        assertEquals(PairingExchange.Phase.REQUESTED, exchange.phase)
    }
}
