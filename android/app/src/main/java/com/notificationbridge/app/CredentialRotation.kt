package com.notificationbridge.app

// Which stored credential the transport tries next, when both a pending one (from a pairing whose
// confirmation never arrived) and the previous active one exist (PROTOCOL.md section 10.3).
//
// The phone can't tell "the PC is unreachable" from "the PC never activated the pending
// credential" from a network failure, so network failures are treated as inconclusive:
// - The pending credential is tried first (after a restart too): it is the newer pairing.
// - After `switchAfter` consecutive network failures on one credential the other is tried, and so
//   on, alternating. Neither can starve the other, and a temporary outage never discards anything.
//   The pace of attempts is the transport's capped exponential backoff, so retries stay bounded.
// - Only a definitive answer from a PC changes what is stored: acceptance of the pending credential
//   promotes it; rejection of the pending credential drops it from the rotation (it is then
//   discarded by the caller); rejection of the active one leaves only the pending one in play
//   (the active one is kept on disk, just not used).
class CredentialRotation(private val switchAfter: Int = DEFAULT_SWITCH_AFTER) {
    enum class Slot { PENDING, ACTIVE }

    var current: Slot? = null
        private set

    private var hasPending = false
    private var hasActive = false
    private var activeRejected = false
    private var failures = 0

    fun reset(hasPending: Boolean, hasActive: Boolean): Slot? {
        this.hasPending = hasPending
        this.hasActive = hasActive
        activeRejected = false
        failures = 0
        current = when {
            hasPending -> Slot.PENDING
            hasActive -> Slot.ACTIVE
            else -> null
        }
        return current
    }

    // A network-level failure (unreachable, timeout, dropped): inconclusive.
    fun onTransientFailure(): Slot? {
        failures++
        val bothUsable = hasPending && hasActive && !activeRejected
        if (bothUsable && failures >= switchAfter) {
            current = if (current == Slot.PENDING) Slot.ACTIVE else Slot.PENDING
            failures = 0
        }
        return current
    }

    // An inconclusive answer that makes the current credential pointless to retry right now (the
    // pending credential's address answered with another certificate): try the other one at once.
    fun switchToOther(): Slot? {
        if (hasPending && hasActive && !activeRejected) {
            current = if (current == Slot.PENDING) Slot.ACTIVE else Slot.PENDING
            failures = 0
        }
        return current
    }

    fun onAuthenticated() {
        failures = 0
    }

    // The PC definitively rejected the pending credential (it never activated it).
    fun onPendingRejected(): Slot? {
        hasPending = false
        failures = 0
        current = if (hasActive && !activeRejected) Slot.ACTIVE else null
        return current
    }

    // The PC definitively rejected the active credential (unknown device, revoked, re-pair needed).
    fun onActiveRejected(): Slot? {
        activeRejected = true
        failures = 0
        current = if (hasPending) Slot.PENDING else null
        return current
    }

    companion object {
        const val DEFAULT_SWITCH_AFTER = 2
    }
}
