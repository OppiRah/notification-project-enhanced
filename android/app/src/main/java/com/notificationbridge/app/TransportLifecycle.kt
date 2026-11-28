package com.notificationbridge.app

// Connection/authentication state machine behind TransportClient, kept free of Android and OkHttp
// so it can be unit tested. Not thread-safe on its own: TransportClient calls it under one lock.
//
// Rules:
// - Every connection attempt gets a new generation and starts unauthenticated. Events from any
//   other generation (a superseded or already-finished socket) are ignored.
// - Notifications may be sent only on the current generation, after its own AUTH_RESULT succeeded.
// - The first terminal event of a generation decides what happens next; later events of that
//   generation (e.g. the close that follows a failure) are ignored, so only one retry is scheduled.
// - Network failures retry with exponential backoff. An authentication rejection retries slowly.
//   A revoked/unknown device or a changed PC certificate stops retrying: re-pairing is required.
//   The stored credential is never erased here.
class TransportLifecycle(
    private val initialBackoffMs: Long = INITIAL_BACKOFF_MS,
    private val maxBackoffMs: Long = MAX_BACKOFF_MS,
    private val authRejectedRetryMs: Long = AUTH_REJECTED_RETRY_MS,
) {
    // OUTDATED_PAIRING: the credential comes from protocol v1 (stored locally, or the PC says so).
    enum class RepairReason { UNKNOWN_DEVICE, REVOKED, PC_IDENTITY_CHANGED, INVALID_STORED_CREDENTIAL, OUTDATED_PAIRING }

    sealed class Action {
        object None : Action()
        // Answer this connection's AUTH_CHALLENGE (protocol v2).
        class SendAuthenticate(val serverNonce: ByteArray) : Action()
        object Authenticated : Action()
        data class Reconnect(val delayMs: Long) : Action()
        data class RepairRequired(val reason: RepairReason) : Action()
    }

    var state: TransportClient.State = TransportClient.State.NOT_PAIRED
        private set

    var repairReason: RepairReason? = null
        private set

    private var lastGeneration = 0
    private var activeGeneration = NONE
    private var authenticatedGeneration = NONE
    private var backoffMs = initialBackoffMs

    // Whether the current generation already answered a challenge: one answer per connection.
    private var challengeAnswered = false

    // Called by start(): forget a previous backoff or repair-required state and try afresh.
    fun reset() {
        backoffMs = initialBackoffMs
        repairReason = null
    }

    fun beginConnect(): Int {
        val generation = ++lastGeneration
        activeGeneration = generation
        authenticatedGeneration = NONE
        challengeAnswered = false
        state = TransportClient.State.CONNECTING
        return generation
    }

    // The stored credential can't be used at all (e.g. it is from protocol v1): don't connect.
    fun requireRepair(reason: RepairReason): Action = repairRequired(reason)

    fun stop(newState: TransportClient.State) {
        activeGeneration = NONE
        authenticatedGeneration = NONE
        state = newState
    }

    fun canSend(generation: Int): Boolean =
        generation != NONE && generation == activeGeneration && generation == authenticatedGeneration

    // Protocol v2: after the WebSocket opens, the phone waits for the PC's AUTH_CHALLENGE.
    fun onOpen(generation: Int): Action {
        if (generation != activeGeneration) return Action.None
        state = TransportClient.State.AUTHENTICATING
        return Action.None
    }

    // Only the first challenge of a connection is answered; a repeated challenge is ignored, and a
    // malformed one is treated as a broken connection.
    fun onChallenge(generation: Int, serverNonce: ByteArray?): Action {
        if (generation != activeGeneration || state != TransportClient.State.AUTHENTICATING || challengeAnswered) {
            return Action.None
        }
        if (serverNonce == null || serverNonce.size != ProtocolV2.NONCE_BYTES) return transientFailure()
        challengeAnswered = true
        return Action.SendAuthenticate(serverNonce)
    }

    fun onAuthResult(generation: Int, success: Boolean, error: String?): Action {
        // An AUTH_RESULT for a challenge this connection never answered means nothing.
        if (generation != activeGeneration || state != TransportClient.State.AUTHENTICATING || !challengeAnswered) {
            return Action.None
        }
        if (success) {
            authenticatedGeneration = generation
            backoffMs = initialBackoffMs
            state = TransportClient.State.CONNECTED
            return Action.Authenticated
        }
        if (error == UNKNOWN_DEVICE_ERROR) return repairRequired(RepairReason.UNKNOWN_DEVICE)
        if (error == REPAIR_REQUIRED_ERROR) return repairRequired(RepairReason.OUTDATED_PAIRING)
        finish(TransportClient.State.AUTH_REJECTED)
        return Action.Reconnect(authRejectedRetryMs)
    }

    fun onFailure(generation: Int, failure: Throwable): Action {
        if (generation != activeGeneration) return Action.None
        if (isPinMismatch(failure)) return repairRequired(RepairReason.PC_IDENTITY_CHANGED)
        return transientFailure()
    }

    fun onClosing(generation: Int, code: Int, reason: String): Action {
        if (generation != activeGeneration) return Action.None
        if (code == POLICY_VIOLATION && reason == REVOKED_CLOSE_REASON) return repairRequired(RepairReason.REVOKED)
        return transientFailure()
    }

    fun onStoredCredentialInvalid(generation: Int): Action {
        if (generation != activeGeneration) return Action.None
        return repairRequired(RepairReason.INVALID_STORED_CREDENTIAL)
    }

    private fun transientFailure(): Action {
        finish(TransportClient.State.DISCONNECTED)
        val delay = backoffMs
        backoffMs = (backoffMs * 2).coerceAtMost(maxBackoffMs)
        return Action.Reconnect(delay)
    }

    private fun repairRequired(reason: RepairReason): Action {
        finish(TransportClient.State.REPAIR_REQUIRED)
        repairReason = reason
        return Action.RepairRequired(reason)
    }

    private fun finish(newState: TransportClient.State) {
        activeGeneration = NONE
        authenticatedGeneration = NONE
        state = newState
    }

    companion object {
        private const val NONE = 0
        const val INITIAL_BACKOFF_MS = 1_000L
        const val MAX_BACKOFF_MS = 30_000L

        // A rejection that isn't "unknown device" (clock skew, bad proof, PC store unavailable)
        // won't fix itself in seconds; retry rarely instead of hammering the PC.
        const val AUTH_REJECTED_RETRY_MS = 5 * 60_000L

        // Must match the PC's ProtocolMessages.AuthErrors (UnknownDevice, RepairRequired) and
        // LocalWebSocketReceiver.RevokedCloseReason.
        const val UNKNOWN_DEVICE_ERROR = "unknown device"
        const val REPAIR_REQUIRED_ERROR = "re-pair required"
        const val REVOKED_CLOSE_REASON = "device revoked"
        const val POLICY_VIOLATION = 1008

        fun isPinMismatch(failure: Throwable): Boolean {
            var current: Throwable? = failure
            var depth = 0
            while (current != null && depth++ < 16) {
                if (current is TlsTrust.PinMismatchException) return true
                current = current.cause
            }
            return false
        }
    }
}
