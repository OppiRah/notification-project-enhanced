package com.notificationbridge.app

import android.content.Context
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class TrustedPcStoreMigrationTest {

    private val context: Context = RuntimeEnvironment.getApplication()
    private val keys: SoftwareKeySource

    init {
        TestCredentials.wipe(context)
        keys = TestCredentials.install()
    }

    @After
    fun tearDown() = TestCredentials.wipe(context)

    private val legacyPrefs get() = context.getSharedPreferences("trusted_pc", Context.MODE_PRIVATE)
    private val v2Prefs get() = context.getSharedPreferences("trusted_pc_v2", Context.MODE_PRIVATE)

    private fun writeLegacy(secret: String = "bGVnYWN5LWFjdGl2ZQ==", pendingSecret: String? = "bGVnYWN5LXBlbmRpbmc=") {
        val e = legacyPrefs.edit()
            .putString("hosts", "10.0.0.2").putInt("port", 7787).putString("fingerprint", "AB".repeat(32))
            .putString("device_id", "dev-1").putString("secret", secret).putString("pc_name", "Desk").putInt("protocol_version", 2)
        if (pendingSecret != null) {
            e.putString("pending_hosts", "10.0.0.3").putInt("pending_port", 7787).putString("pending_fingerprint", "CD".repeat(32))
                .putString("pending_device_id", "dev-1").putString("pending_secret", pendingSecret).putInt("pending_protocol_version", 2)
        }
        e.commit()
    }

    private fun legacySnapshot() = legacyPrefs.all.toMap()

    @Test
    fun `plaintext credentials are migrated, encrypted, verified and the original is kept`() {
        writeLegacy()
        val before = legacySnapshot()

        val active = TrustedPcStore.load(context)!!
        val pending = TrustedPcStore.loadPending(context)!!

        assertEquals("bGVnYWN5LWFjdGl2ZQ==", active.sharedSecretBase64)
        assertEquals(listOf("10.0.0.2"), active.hosts)
        assertEquals("bGVnYWN5LXBlbmRpbmc=", pending.sharedSecretBase64)
        assertEquals(before, legacySnapshot())
        assertEquals("verified", v2Prefs.getString("migration_state", null))
        for (value in v2Prefs.all.values) {
            assertFalse(value.toString().contains("bGVnYWN5"))
        }
    }

    @Test
    fun `nothing to migrate gives an empty, usable store`() {
        assertTrue(TrustedPcStore.active(context) is TrustedPcStore.Slot.Empty)
        assertTrue(TrustedPcStore.pending(context) is TrustedPcStore.Slot.Empty)
        assertEquals("verified", v2Prefs.getString("migration_state", null))
    }

    @Test
    fun `an interrupted migration resumes to the same result at every boundary`() {
        for (point in listOf("android:in-progress-recorded", "android:records-written", "android:verified")) {
            TestCredentials.wipe(context)
            writeLegacy()
            var crashed = false
            TrustedPcStore.checkpoint = { if (it == point && !crashed) { crashed = true; throw IllegalStateException("simulated crash") } }

            assertTrue(point, TrustedPcStore.active(context) is TrustedPcStore.Slot.Unavailable)
            assertTrue(point, crashed)
            TrustedPcStore.checkpoint = null

            assertEquals(point, "bGVnYWN5LWFjdGl2ZQ==", TrustedPcStore.load(context)?.sharedSecretBase64)
            assertEquals(point, "bGVnYWN5LXBlbmRpbmc=", TrustedPcStore.loadPending(context)?.sharedSecretBase64)
            assertNotNull(legacyPrefs.getString("secret", null))
        }
    }

    // The read-back check must compare contents, not just "it decrypts": a record that decrypts fine
    // but differs from the source must keep the migration unverified.
    @Test
    fun `a read-back that decrypts but differs from the source is not accepted`() {
        writeLegacy(pendingSecret = null)
        TrustedPcStore.checkpoint = { point ->
            if (point == "android:records-written") {
                val other = TrustedPc(listOf("6.6.6.6"), 1, "EE".repeat(32), "dev-1", "b3RoZXI=")
                val forged = TrustedPcStore.cipher.encrypt(
                    org.json.JSONObject().put("hosts", org.json.JSONArray(other.hosts)).put("port", other.port)
                        .put("fingerprint", other.certFingerprint).put("deviceId", other.deviceId).put("secret", other.sharedSecretBase64)
                        .put("pcName", "").put("protocolVersion", 2).toString().toByteArray(), "active")
                v2Prefs.edit().putString("active_record", forged).commit()
            }
        }

        assertTrue(TrustedPcStore.active(context) is TrustedPcStore.Slot.Unavailable)
        assertEquals(false, v2Prefs.getString("migration_state", null) == "verified")
        assertNotNull(legacyPrefs.getString("secret", null))
    }

    @Test
    fun `an interrupted migration whose source changed fails closed`() {
        writeLegacy()
        TrustedPcStore.checkpoint = { if (it == "android:records-written") throw IllegalStateException() }
        TrustedPcStore.load(context)
        TrustedPcStore.checkpoint = null
        legacyPrefs.edit().putString("secret", "Y2hhbmdlZA==").commit()

        val slot = TrustedPcStore.active(context)

        assertTrue(slot is TrustedPcStore.Slot.Unavailable)
        assertTrue((slot as TrustedPcStore.Slot.Unavailable).reason.contains("changed"))
        assertFalse(TrustedPcStore.savePending(context, TrustedPc(listOf("1.2.3.4"), 1, "AB".repeat(32), "d", "eA==")))
    }

    @Test
    fun `encrypted records without a migration record are never overwritten`() {
        writeLegacy()
        v2Prefs.edit().putString("active_record", "nbk1:AAAA").commit()

        assertTrue(TrustedPcStore.active(context) is TrustedPcStore.Slot.Unavailable)
        assertEquals("nbk1:AAAA", v2Prefs.getString("active_record", null))
    }

    @Test
    fun `after migration the plaintext original is never used again, even after unpairing`() {
        writeLegacy()
        TrustedPcStore.load(context)

        TrustedPcStore.clear(context)

        assertNull(TrustedPcStore.load(context))
        assertNull(TrustedPcStore.loadPending(context))
        assertNotNull("the plaintext original is preserved", legacyPrefs.getString("secret", null))
    }

    @Test
    fun `a damaged record is unavailable, not replaced, and nothing falls back to plaintext`() {
        writeLegacy(pendingSecret = null)
        TrustedPcStore.load(context)
        val record = v2Prefs.getString("active_record", null)!!
        v2Prefs.edit().putString("active_record", record.dropLast(4) + "AAAA").commit()

        assertTrue(TrustedPcStore.active(context) is TrustedPcStore.Slot.Unavailable)
        assertNull(TrustedPcStore.load(context))
        assertEquals(record.dropLast(4) + "AAAA", v2Prefs.getString("active_record", null))
    }

    @Test
    fun `a lost key makes credentials unavailable instead of silently replacing them`() {
        writeLegacy(pendingSecret = null)
        TrustedPcStore.load(context)
        val lost = TestCredentials.install(SoftwareKeySource())

        assertTrue(TrustedPcStore.active(context) is TrustedPcStore.Slot.Unavailable)
        assertEquals(0, lost.created)
    }

    @Test
    fun `promotion replaces the active credential only from a readable pending one`() {
        TrustedPcStore.savePending(context, TrustedPc(listOf("10.0.0.2"), 7787, "AB".repeat(32), "dev-1", "b2xk"))
        TrustedPcStore.promotePending(context)
        TrustedPcStore.savePending(context, TrustedPc(listOf("10.0.0.2"), 7787, "AB".repeat(32), "dev-1", "bmV3"))
        v2Prefs.edit().putString("pending_record", "nbk1:" + "A".repeat(40)).commit()

        assertFalse(TrustedPcStore.promotePending(context))
        assertEquals("b2xk", TrustedPcStore.load(context)!!.sharedSecretBase64)
    }
}
