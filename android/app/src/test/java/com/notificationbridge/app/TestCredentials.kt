package com.notificationbridge.app

import android.content.Context
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

// Robolectric has no AndroidKeyStore. Tests use an in-memory AES-256 key with the SAME
// CredentialCipher code (record format, AES-GCM, IV handling, slot binding) as production; only
// the key's home differs. Keystore-specific behaviour (hardware backing, key loss on a real device)
// is not exercised here.
class SoftwareKeySource : CredentialKeySource {
    var key: SecretKey? = null
    var created = 0

    override fun key(create: Boolean): SecretKey? {
        key?.let { return it }
        if (!create) return null
        created++
        return KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it }
    }
}

object TestCredentials {
    fun install(keys: SoftwareKeySource = SoftwareKeySource()): SoftwareKeySource {
        TrustedPcStore.cipher = CredentialCipher(keys)
        TrustedPcStore.checkpoint = null
        return keys
    }

    // Wipes every preferences file the store uses (tests only).
    fun wipe(context: Context) {
        for (name in listOf("trusted_pc", "trusted_pc_v2", "device")) {
            context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        }
        TrustedPcStore.checkpoint = null
    }
}
