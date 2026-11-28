package com.notificationbridge.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject

// Connects to the paired PC over TLS pinned to its certificate fingerprint (ADR-009, ADR-012) and
// authenticates each connection by answering that connection's AUTH_CHALLENGE with
// HMAC(K, "NB2-AUTH" || deviceId || serverNonce || clientNonce || fp) (PROTOCOL.md section 10.4).
// Notifications are only ever sent on a connection whose own AUTH_RESULT succeeded. The
// connection/retry decisions live in TransportLifecycle; this object does the I/O and calls it
// under `lock`, from OkHttp, binder and main threads alike.
object TransportClient {

    enum class State { NOT_PAIRED, DISCONNECTED, CONNECTING, AUTHENTICATING, CONNECTED, AUTH_REJECTED, REPAIR_REQUIRED }

    // What phone-side unpairing achieved. Only REMOVED_ON_PC means the PC no longer trusts this phone.
    enum class UnpairOutcome { REMOVED_ON_PC, PC_COULD_NOT_SAVE, NOT_CONNECTED, NO_ANSWER }

    private const val TAG = "NotificationBridge"
    private const val UNPAIR_TIMEOUT_MS = 10_000L

    // PC answers that prove a credential is not (or no longer) valid there (PROTOCOL.md 10.4).
    // Anything else, e.g. "trusted device store unavailable", is a temporary PC-side problem.
    private val DEFINITIVE_REJECTIONS = setOf("unknown device", "invalid proof", "re-pair required")

    // Without pings OkHttp never notices a half-open connection (Wi-Fi dropped, PC asleep), so
    // send() would keep "succeeding" into a dead socket. A missed pong fails the connection,
    // which triggers the normal reconnect path.
    private const val PING_INTERVAL_SECONDS = 15L

    private val lock = Any()
    private val handler = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<(State) -> Unit>()
    private val lifecycle = TransportLifecycle()
    private val random = SecureRandom()

    // The socket of the current generation (or of the last one, once it has finished).
    private var webSocket: WebSocket? = null
    private var generation = 0
    private var manuallyStopped = true
    private var appContext: Context? = null

    // The stored credentials and which one is in use (CredentialRotation decides).
    private var activePc: TrustedPc? = null
    private var pendingPc: TrustedPc? = null
    private val rotation = CredentialRotation()
    private var current: TrustedPc? = null
    private var usingPending = false
    private var hostIndex = 0

    private var unpairCallback: ((UnpairOutcome, String?) -> Unit)? = null
    private val unpairTimeout = Runnable { finishUnpair(UnpairOutcome.NO_ANSWER, null) }

    val state: State
        get() = synchronized(lock) { lifecycle.state }

    val repairReason: TransportLifecycle.RepairReason?
        get() = synchronized(lock) { lifecycle.repairReason }

    fun addStateListener(listener: (State) -> Unit) = listeners.add(listener)
    fun removeStateListener(listener: (State) -> Unit) = listeners.remove(listener)

    // Also the way out of REPAIR_REQUIRED/AUTH_REJECTED: called after pairing and whenever the
    // listener service (re)connects. Never erases the active credential.
    fun start(context: Context) {
        val ctx = context.applicationContext
        val pendingSlot = TrustedPcStore.pending(ctx)
        val activeSlot = TrustedPcStore.active(ctx)
        val pending = (pendingSlot as? TrustedPcStore.Slot.Present)?.pc?.takeIf { it.protocolVersion >= ProtocolV2.VERSION }
        val activeStored = (activeSlot as? TrustedPcStore.Slot.Present)?.pc
        // A protocol v1 pairing can't authenticate with a v2 PC; it is never tried.
        val active = activeStored?.takeIf { it.protocolVersion >= ProtocolV2.VERSION }
        synchronized(lock) {
            appContext = ctx
            // A reconnect queued for a previously paired PC holds that PC's address; left alone it
            // would fire later, cancel this new connection, and keep retrying the stale address.
            handler.removeCallbacks(reconnectRunnable)
            closeSocketLocked()
            lifecycle.reset()
            activePc = active
            pendingPc = pending
            when (val slot = rotation.reset(hasPending = pending != null, hasActive = active != null)) {
                null -> {
                    manuallyStopped = true
                    current = null
                    when {
                        activeStored != null ->
                            lifecycle.requireRepair(TransportLifecycle.RepairReason.OUTDATED_PAIRING)
                        // Stored, but can't be decrypted (key lost, data damaged): never guessed at.
                        activeSlot is TrustedPcStore.Slot.Unavailable || pendingSlot is TrustedPcStore.Slot.Unavailable ->
                            lifecycle.requireRepair(TransportLifecycle.RepairReason.INVALID_STORED_CREDENTIAL)
                        else -> lifecycle.stop(State.NOT_PAIRED)
                    }
                }
                else -> {
                    manuallyStopped = false
                    hostIndex = 0
                    selectLocked(slot)
                    connectLocked(current!!)
                }
            }
        }
        notifyState()
    }

    private fun selectLocked(slot: CredentialRotation.Slot) {
        usingPending = slot == CredentialRotation.Slot.PENDING
        current = if (usingPending) pendingPc else activePc
    }

    fun stop() {
        synchronized(lock) {
            manuallyStopped = true
            handler.removeCallbacks(reconnectRunnable)
            closeSocketLocked()
            lifecycle.stop(State.DISCONNECTED)
        }
        notifyState()
    }

    fun send(json: String) {
        val sent = synchronized(lock) {
            val socket = webSocket
            socket != null && lifecycle.canSend(generation) && socket.send(json)
        }
        if (!sent) {
            BridgeLogger.w(TAG, "Dropped message: transport not authenticated")
        }
    }

    // Phone-side unpair. If authenticated, asks the PC to remove this phone and waits for its answer;
    // in every case the local pairing is wiped afterwards. The outcome says whether the PC actually
    // removed it: NOT_CONNECTED / NO_ANSWER / PC_COULD_NOT_SAVE mean it must still be removed on the PC.
    fun unpair(context: Context, onDone: (UnpairOutcome, String?) -> Unit) {
        val ctx = context.applicationContext
        val sentRequest = synchronized(lock) {
            appContext = ctx
            val socket = webSocket
            val pc = current
            if (socket != null && pc != null && lifecycle.canSend(generation) && unpairCallback == null &&
                socket.send(ProtocolMessages.unpair(pc.deviceId))
            ) {
                unpairCallback = onDone
                handler.postDelayed(unpairTimeout, UNPAIR_TIMEOUT_MS)
                true
            } else {
                false
            }
        }
        if (!sentRequest) {
            wipeLocal(ctx)
            onDone(UnpairOutcome.NOT_CONNECTED, null)
        }
    }

    private fun finishUnpair(outcome: UnpairOutcome, error: String?) {
        val callback = synchronized(lock) {
            handler.removeCallbacks(unpairTimeout)
            unpairCallback.also { unpairCallback = null }
        } ?: return
        appContext?.let { wipeLocal(it) }
        callback(outcome, error)
    }

    private fun wipeLocal(context: Context) {
        stop()
        synchronized(lock) { current = null }
        TrustedPcStore.clear(context)
        synchronized(lock) { lifecycle.stop(State.NOT_PAIRED) }
        notifyState()
    }

    private val reconnectRunnable = Runnable {
        synchronized(lock) {
            val pc = current
            if (!manuallyStopped && pc != null) connectLocked(pc)
        }
        notifyState()
    }

    private fun closeSocketLocked() {
        webSocket?.close(1000, "client stopping")
        webSocket = null
    }

    private fun connectLocked(pc: TrustedPc) {
        // start() can be called while a connection already exists (MainActivity and the listener
        // service both call it); drop the old socket rather than leaking a second live one. Its
        // late callbacks carry the old generation and are ignored.
        webSocket?.cancel()
        webSocket = null
        val thisGeneration = lifecycle.beginConnect()
        generation = thisGeneration
        val host = pc.hosts[hostIndex % pc.hosts.size]

        val (socketFactory, trustManager) = TlsTrust.pinnedSocketFactory(pc.certFingerprint)
        val client = OkHttpClient.Builder()
            .sslSocketFactory(socketFactory, trustManager)
            .pingInterval(PING_INTERVAL_SECONDS, TimeUnit.SECONDS)
            // Identity is verified by exact certificate fingerprint pinning above, a stronger
            // guarantee than hostname/CN matching -- the self-signed cert has no SAN for the
            // PC's LAN IP, so default hostname verification would otherwise reject it.
            .hostnameVerifier { _, _ -> true }
            .build()

        val request = Request.Builder().url("wss://$host:${pc.port}/ws/").build()
        webSocket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                synchronized(lock) { lifecycle.onOpen(thisGeneration) }
                notifyState()
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val json = try {
                    JSONObject(text)
                } catch (e: org.json.JSONException) {
                    return
                }
                if (json.optInt("protocolVersion", -1) != ProtocolV2.VERSION) return
                val payload = json.optJSONObject("payload") ?: JSONObject()
                when (json.optString("messageType")) {
                    "AUTH_CHALLENGE" -> {
                        val nonce = decode(payload.optString("nonce"))
                        val action = synchronized(lock) { lifecycle.onChallenge(thisGeneration, nonce) }
                        if (action is TransportLifecycle.Action.SendAuthenticate) {
                            if (!sendAuthenticate(webSocket, pc, action.serverNonce)) {
                                apply(synchronized(lock) { lifecycle.onStoredCredentialInvalid(thisGeneration) }, pc, webSocket)
                                return
                            }
                            notifyState()
                        } else {
                            apply(action, pc, webSocket)
                        }
                    }
                    "AUTH_RESULT" -> {
                        val success = payload.optBoolean("success", false)
                        val error = if (payload.isNull("error")) null else payload.optString("error")
                        val (action, wasPending) = synchronized(lock) {
                            lifecycle.onAuthResult(thisGeneration, success, error) to usingPending
                        }
                        val definitive = !success && action !is TransportLifecycle.Action.None && isDefinitiveRejection(error)
                        when {
                            // The PC never activated the unconfirmed credential: e.g. a re-pairing of
                            // the same device id was interrupted, so the PC still holds the old
                            // secret and answers "invalid proof". Drop it, use the previous pairing.
                            definitive && wasPending -> fallBackFromPending(webSocket, error ?: "rejected")
                            // The PC rejected the previous pairing while an unconfirmed one exists
                            // (e.g. the PC activated the new secret): try that one instead of stopping.
                            definitive && hasPendingLocked() -> switchToPending(webSocket, error ?: "rejected")
                            // A non-definitive rejection (e.g. the PC's store is temporarily
                            // unavailable) never discards anything; it is retried like a network failure.
                            else -> apply(action, pc, webSocket)
                        }
                    }
                    "UNPAIR_RESULT" -> {
                        val success = payload.optBoolean("success", false)
                        val error = if (payload.isNull("error")) null else payload.optString("error")
                        finishUnpair(if (success) UnpairOutcome.REMOVED_ON_PC else UnpairOutcome.PC_COULD_NOT_SAVE, error)
                    }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                // Complete the close handshake the PC started, then decide what the close meant.
                webSocket.close(1000, null)
                apply(synchronized(lock) { lifecycle.onClosing(thisGeneration, code, reason) }, pc, webSocket)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                apply(synchronized(lock) { lifecycle.onClosing(thisGeneration, code, reason) }, pc, webSocket)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                apply(synchronized(lock) { lifecycle.onFailure(thisGeneration, t) }, pc, webSocket)
            }
        })
    }

    private fun apply(action: TransportLifecycle.Action, pc: TrustedPc, socket: WebSocket) {
        when (action) {
            is TransportLifecycle.Action.None, is TransportLifecycle.Action.SendAuthenticate -> return
            is TransportLifecycle.Action.Authenticated -> {
                BridgeLogger.i(TAG, "Transport authenticated")
                // The PC accepted the credential from an interrupted pairing (the only evidence that
                // counts): make it the active one.
                val promote = synchronized(lock) {
                    rotation.onAuthenticated()
                    usingPending.also { usingPending = false }
                }
                if (promote) {
                    val promoted = appContext?.let { TrustedPcStore.promotePending(it) } == true
                    synchronized(lock) {
                        if (promoted) {
                            activePc = pendingPc
                            pendingPc = null
                            rotation.reset(hasPending = false, hasActive = true)
                        }
                    }
                }
            }
            is TransportLifecycle.Action.Reconnect -> scheduleRetry(socket, action.delayMs)
            is TransportLifecycle.Action.RepairRequired -> {
                val (wasPending, pendingExists, activeExists) = synchronized(lock) { Triple(usingPending, pendingPc != null, activePc != null) }
                val mismatch = action.reason == TransportLifecycle.RepairReason.PC_IDENTITY_CHANGED
                when {
                    // The pending credential's PC presented another certificate: that says nothing
                    // about whether the credential is valid (another device may answer at that
                    // address), so it is not discarded. Use the previous pairing meanwhile.
                    wasPending && mismatch && activeExists -> switchToActive(socket)
                    // No previous pairing: stop (re-pairing required) but keep the pending
                    // credential; the next start tries it again.
                    wasPending && mismatch -> {
                        socket.close(1000, null)
                        synchronized(lock) { handler.removeCallbacks(reconnectRunnable) }
                        BridgeLogger.w(TAG, "Unconfirmed pairing's PC presented another certificate; not retrying")
                    }
                    wasPending -> fallBackFromPending(socket, action.reason.toString())
                    pendingExists -> switchToPending(socket, action.reason.toString())
                    else -> {
                        socket.close(1000, null)
                        synchronized(lock) { handler.removeCallbacks(reconnectRunnable) }
                        BridgeLogger.w(TAG, "Re-pairing required (${action.reason}); not retrying")
                    }
                }
            }
        }
        notifyState()
    }

    // An inconclusive failure: retry after the backoff, alternating pending/active as the rotation says.
    private fun scheduleRetry(socket: WebSocket, delayMs: Long) {
        socket.close(1000, null)
        synchronized(lock) {
            if (!manuallyStopped) {
                rotation.onTransientFailure()?.let { selectLocked(it) }
                hostIndex++ // try the PC's next address, if it has several
                handler.removeCallbacks(reconnectRunnable)
                handler.postDelayed(reconnectRunnable, delayMs)
            }
        }
        BridgeLogger.w(TAG, "Transport not connected; retrying in $delayMs ms with the ${if (synchronized(lock) { usingPending }) "unconfirmed" else "current"} pairing")
        notifyState()
    }

    private fun hasPendingLocked(): Boolean = synchronized(lock) { pendingPc != null }

    // The PC definitively rejected the previous pairing while an unconfirmed one exists: use that one
    // now. The previous credential stays on disk (unused); nothing is deleted.
    private fun switchToPending(socket: WebSocket, why: String) {
        socket.close(1000, null)
        BridgeLogger.w(TAG, "Previous pairing rejected ($why); trying the unconfirmed one")
        synchronized(lock) {
            handler.removeCallbacks(reconnectRunnable)
            val slot = rotation.onActiveRejected() ?: return
            selectLocked(slot)
            lifecycle.reset()
            connectLocked(current!!)
        }
        notifyState()
    }

    private fun switchToActive(socket: WebSocket) {
        socket.close(1000, null)
        synchronized(lock) {
            handler.removeCallbacks(reconnectRunnable)
            selectLocked(rotation.switchToOther() ?: return)
            lifecycle.reset()
            connectLocked(current!!)
        }
        notifyState()
    }

    private fun isDefinitiveRejection(error: String?) = error in DEFINITIVE_REJECTIONS

    // The unconfirmed credential from an interrupted pairing was rejected, so the PC never
    // activated it: drop it and carry on with the previous (active) pairing, if there is one.
    // The active credential is never touched here.
    private fun fallBackFromPending(socket: WebSocket, why: String) {
        socket.close(1000, null)
        synchronized(lock) {
            handler.removeCallbacks(reconnectRunnable)
            usingPending = false
        }
        BridgeLogger.w(TAG, "Unconfirmed pairing rejected ($why); discarding it")
        appContext?.let {
            TrustedPcStore.discardPending(it)
            start(it)
        }
    }

    // Returns false if the stored secret can't be used (it is left in place for the user to re-pair).
    private fun sendAuthenticate(webSocket: WebSocket, pc: TrustedPc, serverNonce: ByteArray): Boolean {
        val secret = decode(pc.sharedSecretBase64)
        if (secret == null || secret.size != ProtocolV2.SECRET_BYTES) return false
        val fingerprint = try {
            ProtocolV2.fingerprintBytes(pc.certFingerprint)
        } catch (e: IllegalArgumentException) {
            return false
        }
        val clientNonce = ByteArray(ProtocolV2.NONCE_BYTES).also { random.nextBytes(it) }
        val proof = ProtocolV2.authProof(secret, pc.deviceId, serverNonce, clientNonce, fingerprint)
        webSocket.send(ProtocolMessages.authenticate(pc.deviceId, clientNonce, proof))
        return true
    }

    private fun decode(text: String?): ByteArray? = try {
        if (text.isNullOrEmpty()) null else Base64.getDecoder().decode(text)
    } catch (e: IllegalArgumentException) {
        null
    }

    private fun notifyState() {
        val current = state
        listeners.forEach { it(current) }
    }
}
