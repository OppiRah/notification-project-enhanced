package com.notificationbridge.app

import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class CredentialCipherTest {

    private val keys = SoftwareKeySource()
    private val cipher = CredentialCipher(keys)
    private val secret = "shared-secret-value-123".toByteArray()

    private fun rejects(record: String, slot: String = "active", c: CredentialCipher = cipher) {
        try {
            c.decrypt(record, slot)
            fail("expected the record to be rejected")
        } catch (e: CredentialProtectionException) {
            assertFalse(e.message!!.contains("shared-secret"))
        }
    }

    private fun mutate(record: String, index: (Int) -> Int): String {
        val bytes = Base64.getDecoder().decode(record.removePrefix(CredentialCipher.PREFIX))
        val i = index(bytes.size)
        bytes[i] = (bytes[i].toInt() xor 0x01).toByte()
        return CredentialCipher.PREFIX + Base64.getEncoder().encodeToString(bytes)
    }

    @Test
    fun `round trips and the record holds no plaintext`() {
        val record = cipher.encrypt(secret, "active")

        assertTrue(record.startsWith("nbk1:"))
        assertFalse(String(Base64.getDecoder().decode(record.removePrefix("nbk1:")), Charsets.ISO_8859_1).contains("shared-secret"))
        assertArrayEquals(secret, cipher.decrypt(record, "active"))
        // 12-byte IV + ciphertext + 16-byte tag.
        assertEquals(12 + secret.size + 16, Base64.getDecoder().decode(record.removePrefix("nbk1:")).size)
    }

    @Test
    fun `every record gets a fresh IV`() {
        val ivs = (1..200).map { Base64.getDecoder().decode(cipher.encrypt(secret, "active").removePrefix("nbk1:")).copyOf(12).toList() }

        assertEquals(200, ivs.toSet().size)
    }

    @Test
    fun `tampered ciphertext, tag or IV is rejected`() {
        val record = cipher.encrypt(secret, "active")

        rejects(mutate(record) { 14 })          // ciphertext
        rejects(mutate(record) { it - 1 })      // tag
        rejects(mutate(record) { 0 })           // IV
    }

    @Test
    fun `malformed and truncated records are rejected`() {
        val record = cipher.encrypt(secret, "active")

        rejects("plain:abc")
        rejects("nbk1:not base64!")
        rejects(record.substring(0, 20))
        rejects("nbk1:" + Base64.getEncoder().encodeToString(ByteArray(27)))
    }

    @Test
    fun `a record can't be moved to another slot`() {
        rejects(cipher.encrypt(secret, "pending"), slot = "active")
    }

    @Test
    fun `a missing key is reported, never silently replaced`() {
        val record = cipher.encrypt(secret, "active")
        val lostKey = SoftwareKeySource()

        rejects(record, c = CredentialCipher(lostKey))
        assertEquals("decryption must not create a key", 0, lostKey.created)
    }

    // Regression (Phase 3 self-review): a broken Keystore threw out of the key lookup and crashed
    // the caller instead of reporting the credential as unavailable.
    @Test
    fun `a failing key store is reported as unavailable, not thrown`() {
        val record = cipher.encrypt(secret, "active")
        for (failure in listOf(java.security.UnrecoverableKeyException("broken"), java.security.ProviderException("keystore down"))) {
            val broken = CredentialCipher(object : CredentialKeySource {
                override fun key(create: Boolean): javax.crypto.SecretKey? = throw failure
            })
            rejects(record, c = broken)
            try {
                broken.encrypt(secret, "active")
                fail("expected encryption to report the failure")
            } catch (e: CredentialProtectionException) {
            }
        }
    }

    @Test
    fun `a failing key store makes the store unavailable instead of crashing`() {
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        TestCredentials.wipe(context)
        TestCredentials.install()
        TrustedPcStore.savePending(context, TrustedPc(listOf("1.2.3.4"), 1, "AB".repeat(32), "d", "eA=="))
        TrustedPcStore.cipher = CredentialCipher(object : CredentialKeySource {
            override fun key(create: Boolean): javax.crypto.SecretKey? = throw java.security.ProviderException("keystore down")
        })
        try {
            assertTrue(TrustedPcStore.pending(context) is TrustedPcStore.Slot.Unavailable)
            assertFalse(TrustedPcStore.savePending(context, TrustedPc(listOf("1.2.3.4"), 1, "AB".repeat(32), "d", "eA==")))
        } finally {
            TestCredentials.wipe(context)
            TestCredentials.install()
        }
    }

    @Test
    fun `another key can't open the record`() {
        val record = cipher.encrypt(secret, "active")
        val other = SoftwareKeySource().also { it.key(create = true) }

        rejects(record, c = CredentialCipher(other))
    }
}
