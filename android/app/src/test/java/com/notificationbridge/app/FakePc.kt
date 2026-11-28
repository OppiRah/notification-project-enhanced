package com.notificationbridge.app

import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject

// A protocol v2 "PC" for integration tests: a real TLS WebSocket server on 127.0.0.1 with a freshly
// generated certificate (MockWebServer + okhttp-tls), implementing the PC side of pairing and
// authentication. Behaviour can be altered per test to simulate a misbehaving or interrupted PC.
class FakePc : AutoCloseable {
    private val random = SecureRandom()
    private val held = HeldCertificate.Builder().commonName("NotificationBridge").build()
    private val server = MockWebServer()

    val fingerprint: ByteArray = MessageDigest.getInstance("SHA-256").digest(held.certificate.encoded)
    val sessionId = ByteArray(16).also { random.nextBytes(it) }
    val token = ByteArray(32).also { random.nextBytes(it) }

    // deviceId -> secret K, as the PC's trusted-device store.
    val devices: MutableMap<String, ByteArray> = Collections.synchronizedMap(mutableMapOf())
    val received = CopyOnWriteArrayList<JSONObject>()
    val issuedSecrets = CopyOnWriteArrayList<ByteArray>()
    @Volatile var verifiedRequestProofs = 0
    @Volatile var verifiedAuthProofs = 0

    // Misbehaviour switches.
    @Volatile var corruptResponseProof = false
    @Volatile var rejectConfirm = false
    @Volatile var closeInsteadOfComplete = false
    @Volatile var challengesPerConnection = 1
    @Volatile var authError: String? = null

    init {
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        repeat(8) { server.enqueue(MockResponse().withWebSocketUpgrade(Listener())) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
    }

    val port: Int get() = server.port
    val requestCount: Int get() = server.requestCount

    fun qrText(fingerprintOverride: ByteArray? = null): String {
        fun b64u(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
        return "nbpair:?v=2&n=FAKE-PC&h=127.0.0.1&p=$port&fp=${b64u(fingerprintOverride ?: fingerprint)}" +
            "&s=${b64u(sessionId)}&t=${b64u(token)}"
    }

    fun qr(fingerprintOverride: ByteArray? = null): PairingQr =
        (PairingQr.parse(qrText(fingerprintOverride)) as PairingQr.Result.Valid).qr

    fun messagesOfType(type: String) = received.filter { it.optString("messageType") == type }

    private val openSockets = CopyOnWriteArrayList<WebSocket>()

    // MockWebServer waits for open WebSockets when shutting down; close any still open first.
    override fun close() {
        openSockets.forEach { it.close(1001, "test finished") }
        server.shutdown()
    }

    private fun envelope(type: String, payload: JSONObject) = JSONObject()
        .put("protocolVersion", 2).put("messageType", type).put("messageId", "m")
        .put("timestamp", "2026-01-01T00:00:00Z").put("payload", payload).toString()

    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)
    private fun unb64(s: String) = Base64.getDecoder().decode(s)

    private inner class Listener : WebSocketListener() {
        private var serverNonce = ByteArray(32)
        private var pendingSecret: ByteArray? = null
        private var pendingDevice: String? = null

        override fun onOpen(webSocket: WebSocket, response: Response) {
            openSockets += webSocket
            repeat(challengesPerConnection) {
                serverNonce = ByteArray(32).also { random.nextBytes(it) }
                webSocket.send(envelope("AUTH_CHALLENGE", JSONObject().put("nonce", b64(serverNonce))))
            }
        }

        // Complete the close handshake the phone started, as the real PC does.
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(1000, null)
            openSockets -= webSocket
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            openSockets -= webSocket
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            val json = JSONObject(text)
            received += json
            val p = json.getJSONObject("payload")
            when (json.getString("messageType")) {
                "PAIR_REQUEST" -> {
                    val deviceId = p.getString("deviceId")
                    val expected = ProtocolV2.pairRequestProof(token, sessionId, deviceId, fingerprint)
                    if (!ProtocolV2.proofMatches(expected, unb64(p.getString("proof"))) ||
                        !unb64(p.getString("sessionId")).contentEquals(sessionId)
                    ) {
                        webSocket.send(envelope("PAIR_RESPONSE", JSONObject().put("success", false).put("error", "invalid pairing code")))
                        return
                    }
                    verifiedRequestProofs++
                    val k = ByteArray(32).also { random.nextBytes(it) }
                    issuedSecrets += k
                    pendingSecret = k
                    pendingDevice = deviceId
                    var proof = ProtocolV2.pairResponseProof(token, sessionId, deviceId, fingerprint, k)
                    if (corruptResponseProof) proof = proof.copyOf().also { it[0] = (it[0] + 1).toByte() }
                    webSocket.send(envelope("PAIR_RESPONSE", JSONObject().put("success", true).put("deviceId", deviceId)
                        .put("sharedSecret", b64(k)).put("pcName", "FAKE-PC").put("proof", b64(proof))))
                }
                "PAIR_CONFIRM" -> {
                    val k = pendingSecret ?: return
                    val deviceId = p.getString("deviceId")
                    val ok = deviceId == pendingDevice &&
                        ProtocolV2.proofMatches(ProtocolV2.pairConfirmProof(k, deviceId, sessionId), unb64(p.getString("proof")))
                    when {
                        closeInsteadOfComplete -> {
                            devices[deviceId] = k // the PC activated it, but the phone never hears back
                            webSocket.cancel()
                        }
                        !ok || rejectConfirm ->
                            webSocket.send(envelope("PAIR_COMPLETE", JSONObject().put("success", false).put("error", "the PC could not save the new pairing")))
                        else -> {
                            devices[deviceId] = k
                            webSocket.send(envelope("PAIR_COMPLETE", JSONObject().put("success", true)))
                            webSocket.close(1000, "pairing ended")
                        }
                    }
                }
                "AUTHENTICATE" -> {
                    val deviceId = p.getString("deviceId")
                    val k = devices[deviceId]
                    val ok = k != null && authError == null && ProtocolV2.proofMatches(
                        ProtocolV2.authProof(k, deviceId, serverNonce, unb64(p.getString("clientNonce")), fingerprint),
                        unb64(p.getString("proof")))
                    if (ok) verifiedAuthProofs++
                    // Same error choice as the real PC: unknown id vs. known id with a wrong proof.
                    val error = when {
                        ok -> null
                        authError != null -> authError
                        k == null -> "unknown device"
                        else -> "invalid proof"
                    }
                    webSocket.send(envelope("AUTH_RESULT", JSONObject().put("success", ok).put("error", error ?: JSONObject.NULL)))
                }
                "UNPAIR" -> {
                    devices.remove(p.getString("deviceId"))
                    webSocket.send(envelope("UNPAIR_RESULT", JSONObject().put("success", true)))
                    webSocket.close(1008, "device revoked")
                }
            }
        }
    }
}
