package com.notificationbridge.app

import org.json.JSONException
import org.json.JSONObject
import java.util.Base64

// The phone's side of protocol v2 pairing (PROTOCOL.md section 10.3) as a pure state machine, so
// every step can be unit tested without sockets. PairingClient drives it over a WebSocket whose
// TLS is pinned to the fingerprint from the QR code.
//
//   start()            -> PAIR_REQUEST with HMAC(T, "NB2-PAIR-REQ" || sid || deviceId || fp)
//   PAIR_RESPONSE ok   -> verify HMAC(T, "NB2-PAIR-RESP" || sid || deviceId || fp || K);
//                         only then save K as the PENDING credential and send
//                         PAIR_CONFIRM with HMAC(K, "NB2-PAIR-OK" || deviceId || sid)
//   PAIR_COMPLETE ok   -> promote the pending credential (it replaces any old pairing)
//
// A success flag alone is never trusted: a response without a valid proof is a failure.
class PairingExchange(
    private val qr: PairingQr,
    private val deviceId: String,
    private val deviceName: String,
) {
    enum class Phase { NOT_STARTED, REQUESTED, CONFIRMING, DONE }

    sealed class Step {
        data class Send(val json: String) : Step()
        // Must be durably written before the Send that follows it.
        data class SavePending(val pc: TrustedPc) : Step()
        object PromotePending : Step()
        // discardPending: whether a saved pending credential must be dropped.
        data class Fail(val reason: String, val discardPending: Boolean) : Step()
        data class Succeeded(val pcName: String) : Step()
    }

    var phase = Phase.NOT_STARTED
        private set

    private var secret: ByteArray? = null
    private var pcName: String = qr.pcName

    @Synchronized
    fun start(): Step.Send {
        check(phase == Phase.NOT_STARTED)
        phase = Phase.REQUESTED
        val proof = ProtocolV2.pairRequestProof(qr.token, qr.sessionId, deviceId, qr.fingerprint)
        return Step.Send(ProtocolMessages.pairRequest(qr.sessionId, deviceId, deviceName, proof))
    }

    // Returns the steps to perform, in order. Unexpected or out-of-order messages are ignored.
    @Synchronized
    fun onMessage(text: String): List<Step> {
        val json = try {
            JSONObject(text)
        } catch (e: JSONException) {
            return emptyList()
        }
        if (json.optInt("protocolVersion", -1) != ProtocolV2.VERSION) return emptyList()
        val payload = json.optJSONObject("payload") ?: return emptyList()
        return when (json.optString("messageType")) {
            "PAIR_RESPONSE" -> if (phase == Phase.REQUESTED) onPairResponse(payload) else emptyList()
            "PAIR_COMPLETE" -> if (phase == Phase.CONFIRMING) onPairComplete(payload) else emptyList()
            else -> emptyList() // AUTH_CHALLENGE etc. are not used while pairing.
        }
    }

    // The connection ended before the exchange finished.
    @Synchronized
    fun onConnectionLost(reason: String): Step.Fail? = when (phase) {
        Phase.DONE -> null
        // PAIR_CONFIRM may or may not have reached the PC: keep the pending credential so the
        // transport can find out (it is promoted only if the PC accepts it).
        Phase.CONFIRMING -> end(Step.Fail("connection lost while the PC was confirming ($reason)", discardPending = false))
        else -> end(Step.Fail(reason, discardPending = false))
    }

    private fun onPairResponse(payload: JSONObject): List<Step> {
        if (!payload.optBoolean("success", false)) {
            return listOf(end(Step.Fail(payload.optString("error", "the PC refused the pairing"), discardPending = false)))
        }
        val k = decode(payload.optString("sharedSecret"))
        val proof = decode(payload.optString("proof"))
        val echoedDeviceId = payload.optString("deviceId")
        if (k == null || k.size != ProtocolV2.SECRET_BYTES || echoedDeviceId != deviceId) {
            return listOf(end(Step.Fail("malformed pairing response", discardPending = false)))
        }
        val expected = ProtocolV2.pairResponseProof(qr.token, qr.sessionId, deviceId, qr.fingerprint, k)
        if (!ProtocolV2.proofMatches(expected, proof)) {
            return listOf(end(Step.Fail("the PC's response could not be verified", discardPending = false)))
        }

        secret = k
        payload.optString("pcName").takeIf { it.isNotBlank() }?.let { pcName = it.take(PairingQr.MAX_NAME_LENGTH) }
        phase = Phase.CONFIRMING
        val pc = TrustedPc(
            hosts = qr.hosts,
            port = qr.port,
            certFingerprint = qr.fingerprintHex,
            deviceId = deviceId,
            sharedSecretBase64 = Base64.getEncoder().encodeToString(k),
            pcName = pcName,
            protocolVersion = ProtocolV2.VERSION,
        )
        val confirm = ProtocolV2.pairConfirmProof(k, deviceId, qr.sessionId)
        return listOf(Step.SavePending(pc), Step.Send(ProtocolMessages.pairConfirm(qr.sessionId, deviceId, confirm)))
    }

    private fun onPairComplete(payload: JSONObject): List<Step> {
        if (!payload.optBoolean("success", false)) {
            return listOf(end(Step.Fail(payload.optString("error", "the PC did not complete the pairing"), discardPending = true)))
        }
        phase = Phase.DONE
        return listOf(Step.PromotePending, Step.Succeeded(pcName))
    }

    private fun end(fail: Step.Fail): Step.Fail {
        phase = Phase.DONE
        return fail
    }

    private fun decode(text: String?): ByteArray? = try {
        if (text.isNullOrEmpty()) null else Base64.getDecoder().decode(text)
    } catch (e: IllegalArgumentException) {
        null
    }
}
