package com.notificationbridge.app

import android.content.Context
import org.robolectric.RuntimeEnvironment
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class TrustedPcStoreTest {

    private val context: Context = RuntimeEnvironment.getApplication()

    init {
        TestCredentials.wipe(context)
        TestCredentials.install()
    }

    private fun pc(secret: String, version: Int = 2) =
        TrustedPc(listOf("10.0.0.2", "192.168.1.5"), 7787, "AB".repeat(32), "dev-1", secret, "Desk", version)

    @After
    fun wipe() {
        TestCredentials.wipe(context)
    }

    @Test
    fun `pending credential does not replace the active one until promoted`() {
        TrustedPcStore.promotePending(context)
        assertTrue(TrustedPcStore.savePending(context, pc("old")))
        assertTrue(TrustedPcStore.promotePending(context))

        assertTrue(TrustedPcStore.savePending(context, pc("new")))
        assertEquals("old", TrustedPcStore.load(context)!!.sharedSecretBase64)
        assertEquals("new", TrustedPcStore.loadPending(context)!!.sharedSecretBase64)

        assertTrue(TrustedPcStore.promotePending(context))
        val active = TrustedPcStore.load(context)!!
        assertEquals("new", active.sharedSecretBase64)
        assertEquals(listOf("10.0.0.2", "192.168.1.5"), active.hosts)
        assertEquals("Desk", active.pcName)
        assertEquals(2, active.protocolVersion)
        assertNull(TrustedPcStore.loadPending(context))
    }

    @Test
    fun `discarding the pending credential keeps the active one`() {
        TrustedPcStore.savePending(context, pc("old"))
        TrustedPcStore.promotePending(context)
        TrustedPcStore.savePending(context, pc("new"))

        TrustedPcStore.discardPending(context)

        assertEquals("old", TrustedPcStore.load(context)!!.sharedSecretBase64)
        assertNull(TrustedPcStore.loadPending(context))
    }

    @Test
    fun `a pairing saved before protocol v2 loads as version 1`() {
        context.getSharedPreferences("trusted_pc", Context.MODE_PRIVATE).edit()
            .putString("host", "10.0.0.9").putInt("port", 7787).putString("fingerprint", "CD".repeat(32))
            .putString("device_id", "legacy-id").putString("secret", "c2VjcmV0").commit()

        val legacy = TrustedPcStore.load(context)!!

        assertEquals(1, legacy.protocolVersion)
        assertEquals(listOf("10.0.0.9"), legacy.hosts)
        // Its device id becomes the installation's stable id, so re-pairing replaces the PC entry.
        assertEquals("legacy-id", TrustedPcStore.deviceId(context))
    }

    @Test
    fun `the device id is stable and survives unpairing`() {
        val id = TrustedPcStore.deviceId(context)

        TrustedPcStore.clear(context)

        assertEquals(id, TrustedPcStore.deviceId(context))
    }

    @Test
    fun `clear wipes both slots`() {
        TrustedPcStore.savePending(context, pc("a"))
        TrustedPcStore.promotePending(context)
        TrustedPcStore.savePending(context, pc("b"))

        TrustedPcStore.clear(context)

        assertNull(TrustedPcStore.load(context))
        assertNull(TrustedPcStore.loadPending(context))
    }

    @Test
    fun `toString never prints the secret`() {
        assertFalse(pc("very-secret-value").toString().contains("very-secret-value"))
    }
}
