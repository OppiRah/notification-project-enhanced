package com.notificationbridge.app

import com.notificationbridge.app.CredentialRotation.Slot.ACTIVE
import com.notificationbridge.app.CredentialRotation.Slot.PENDING
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CredentialRotationTest {

    private val rotation = CredentialRotation(switchAfter = 2)

    @Test
    fun `the pending credential is tried first`() {
        assertEquals(PENDING, rotation.reset(hasPending = true, hasActive = true))
    }

    @Test
    fun `pending PC unreachable - after two failures the previous pairing is tried`() {
        rotation.reset(hasPending = true, hasActive = true)

        assertEquals(PENDING, rotation.onTransientFailure())
        assertEquals(ACTIVE, rotation.onTransientFailure())
    }

    @Test
    fun `both unreachable - attempts alternate, so neither credential starves`() {
        rotation.reset(hasPending = true, hasActive = true)

        val sequence = (1..12).map { rotation.onTransientFailure() }

        assertEquals(listOf(PENDING, ACTIVE, ACTIVE, PENDING, PENDING, ACTIVE, ACTIVE, PENDING, PENDING, ACTIVE, ACTIVE, PENDING), sequence)
    }

    @Test
    fun `pending PC reachable again after falling back - it is tried again`() {
        rotation.reset(hasPending = true, hasActive = true)
        repeat(2) { rotation.onTransientFailure() } // now ACTIVE
        assertEquals(ACTIVE, rotation.current)

        repeat(2) { rotation.onTransientFailure() }

        assertEquals(PENDING, rotation.current)
    }

    @Test
    fun `a definitive pending rejection leaves only the previous pairing`() {
        rotation.reset(hasPending = true, hasActive = true)

        assertEquals(ACTIVE, rotation.onPendingRejected())
        repeat(5) { assertEquals(ACTIVE, rotation.onTransientFailure()) }
    }

    @Test
    fun `a rejected previous pairing hands over to the pending one`() {
        rotation.reset(hasPending = true, hasActive = true)
        repeat(2) { rotation.onTransientFailure() }

        assertEquals(PENDING, rotation.onActiveRejected())
        repeat(5) { assertEquals(PENDING, rotation.onTransientFailure()) }
        assertNull(rotation.onPendingRejected())
    }

    @Test
    fun `with no previous pairing the pending one is retried, never dropped by failures`() {
        rotation.reset(hasPending = true, hasActive = false)

        repeat(20) { assertEquals(PENDING, rotation.onTransientFailure()) }
        assertNull(rotation.onPendingRejected())
    }

    @Test
    fun `nothing stored means nothing to try`() {
        assertNull(rotation.reset(hasPending = false, hasActive = false))
    }

    @Test
    fun `a restart starts over with the pending credential`() {
        rotation.reset(hasPending = true, hasActive = true)
        repeat(2) { rotation.onTransientFailure() }

        assertEquals(PENDING, rotation.reset(hasPending = true, hasActive = true))
    }

    @Test
    fun `a successful connection resets the failure count`() {
        rotation.reset(hasPending = true, hasActive = true)
        rotation.onTransientFailure()
        rotation.onAuthenticated()

        assertEquals(PENDING, rotation.onTransientFailure())
    }

    @Test
    fun `an inconclusive certificate mismatch switches immediately when both exist`() {
        rotation.reset(hasPending = true, hasActive = true)
        assertEquals(ACTIVE, rotation.switchToOther())
        rotation.reset(hasPending = true, hasActive = false)
        assertEquals(PENDING, rotation.switchToOther())
    }
}
