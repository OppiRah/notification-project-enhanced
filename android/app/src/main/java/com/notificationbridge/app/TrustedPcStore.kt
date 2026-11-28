package com.notificationbridge.app

import android.content.Context
import android.content.SharedPreferences
import java.security.MessageDigest
import java.util.UUID
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

// The PC this phone is paired with. The fingerprint (uppercase hex) is pinned on every connection.
data class TrustedPc(
    val hosts: List<String>,
    val port: Int,
    val certFingerprint: String,
    val deviceId: String,
    val sharedSecretBase64: String,
    val pcName: String = "",
    // 1 = paired with the old protocol: kept, but it can't connect to a v2 PC; pair again.
    val protocolVersion: Int = ProtocolV2.VERSION,
) {
    val host: String get() = hosts.first()

    // The generated toString would print the shared secret.
    override fun toString() =
        "TrustedPc(hosts=$hosts, port=$port, certFingerprint=$certFingerprint, deviceId=$deviceId, " +
            "sharedSecretBase64=<redacted>, pcName=$pcName, protocolVersion=$protocolVersion)"
}

// Persists the paired PC (SECURITY.md #2 and "Credential storage") in two slots:
// - active: the credential used to connect;
// - pending: a new credential from a pairing whose PC confirmation hasn't arrived yet. It replaces
//   the active one only once the PC has accepted it (TransportClient / PairingClient).
//
// Each slot is one encrypted record (CredentialCipher: AES-256-GCM under an Android Keystore key,
// slot-bound) in the "trusted_pc_v2" preferences. Writes use commit() (synchronous; the whole file
// is replaced atomically). A record that can't be decrypted is reported as Unavailable, never
// replaced, and never answered from the old plaintext data.
//
// Migration from the pre-Phase-3 plaintext preferences ("trusted_pc"), run once before first use:
//   NotMigrated -> record "in_progress:<sha256 of the plaintext source>" -> write both encrypted
//   records -> decrypt them back and compare with the source -> record "verified".
// A crash at any point resumes from the same unchanged source; if the source changed, or encrypted
// records exist without a migration record, nothing is overwritten and the store is Unavailable.
// The plaintext original is never written or deleted (deleting it needs the user's approval).
//
// The installation's device id lives in a separate file and survives unpairing, so re-pairing
// replaces this phone's entry on the PC instead of adding another one. It is an identifier, not a
// secret.
object TrustedPcStore {
    private const val LEGACY_PREFS = "trusted_pc"
    private const val PREFS = "trusted_pc_v2"
    private const val DEVICE_PREFS_NAME = "device"
    private const val KEY_INSTALLATION_ID = "installation_device_id"
    private const val KEY_ACTIVE = "active_record"
    private const val KEY_PENDING = "pending_record"
    private const val KEY_MIGRATION = "migration_state"
    private const val VERIFIED = "verified"
    private const val IN_PROGRESS = "in_progress:"
    const val SLOT_ACTIVE = "active"
    const val SLOT_PENDING = "pending"

    sealed class Slot {
        object Empty : Slot()
        data class Present(val pc: TrustedPc) : Slot()
        data class Unavailable(val reason: String) : Slot()
    }

    // Production: the Android Keystore. Tests replace it (Robolectric has no AndroidKeyStore).
    @Volatile var cipher: CredentialCipher = CredentialCipher(KeystoreKeySource)

    // Test hook: called at each migration boundary; tests throw from it to simulate a crash.
    @Volatile var checkpoint: ((String) -> Unit)? = null

    private val lock = Any()
    @Volatile private var migrationError: String? = null

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun legacy(context: Context) = context.getSharedPreferences(LEGACY_PREFS, Context.MODE_PRIVATE)

    fun active(context: Context): Slot = readSlot(context, KEY_ACTIVE, SLOT_ACTIVE)
    fun pending(context: Context): Slot = readSlot(context, KEY_PENDING, SLOT_PENDING)

    fun load(context: Context): TrustedPc? = (active(context) as? Slot.Present)?.pc
    fun loadPending(context: Context): TrustedPc? = (pending(context) as? Slot.Present)?.pc

    // Why the store can't be used, if migration failed in this process (for the UI and tests).
    fun unavailableReason(context: Context): String? {
        ensureMigrated(context)
        return migrationError
    }

    // Each write returns true only if it reached disk.
    fun savePending(context: Context, pc: TrustedPc): Boolean = synchronized(lock) {
        if (!ensureMigrated(context)) return false
        val record = try {
            cipher.encrypt(serialize(pc).toByteArray(Charsets.UTF_8), SLOT_PENDING)
        } catch (e: CredentialProtectionException) {
            return false
        }
        prefs(context).edit().putString(KEY_PENDING, record).commit()
    }

    // Replaces the active credential with the pending one in a single commit.
    fun promotePending(context: Context): Boolean = synchronized(lock) {
        if (!ensureMigrated(context)) return false
        val pending = (pending(context) as? Slot.Present)?.pc ?: return false
        val record = try {
            cipher.encrypt(serialize(pending).toByteArray(Charsets.UTF_8), SLOT_ACTIVE)
        } catch (e: CredentialProtectionException) {
            return false
        }
        prefs(context).edit().putString(KEY_ACTIVE, record).remove(KEY_PENDING).commit()
    }

    fun discardPending(context: Context): Boolean = synchronized(lock) {
        ensureMigrated(context) && prefs(context).edit().remove(KEY_PENDING).commit()
    }

    // Phone-side unpair: wipes both encrypted slots. The migration record stays (so the old
    // plaintext data is never migrated again) and the plaintext original is not touched.
    fun clear(context: Context): Boolean = synchronized(lock) {
        ensureMigrated(context) && prefs(context).edit().remove(KEY_ACTIVE).remove(KEY_PENDING).commit()
    }

    // Stable per installation. A phone paired before v2 adopts its existing device id, so its old
    // entry on the PC is replaced when it pairs again.
    fun deviceId(context: Context): String {
        val devicePrefs = context.getSharedPreferences(DEVICE_PREFS_NAME, Context.MODE_PRIVATE)
        devicePrefs.getString(KEY_INSTALLATION_ID, null)?.let { return it }
        val id = load(context)?.deviceId ?: readLegacy(legacy(context), "")?.deviceId ?: UUID.randomUUID().toString()
        devicePrefs.edit().putString(KEY_INSTALLATION_ID, id).commit()
        return id
    }

    private fun readSlot(context: Context, key: String, slot: String): Slot {
        if (!ensureMigrated(context)) return Slot.Unavailable(migrationError ?: "credential storage unavailable")
        val record = prefs(context).getString(key, null) ?: return Slot.Empty
        return try {
            Slot.Present(deserialize(String(cipher.decrypt(record, slot), Charsets.UTF_8)))
        } catch (e: CredentialProtectionException) {
            Slot.Unavailable(e.message ?: "unreadable credential")
        } catch (e: JSONException) {
            Slot.Unavailable("the decrypted credential is malformed")
        }
    }

    // True once the encrypted store is the verified, only copy in use.
    private fun ensureMigrated(context: Context): Boolean = synchronized(lock) {
        val p = prefs(context)
        val state = p.getString(KEY_MIGRATION, null)
        if (state == VERIFIED) return true

        val source = listOf(readLegacy(legacy(context), ""), readLegacy(legacy(context), LEGACY_PENDING))
        val sourceHash = sha256(source.joinToString("\n") { it?.let(::serialize) ?: "-" })
        if (state == null && (p.contains(KEY_ACTIVE) || p.contains(KEY_PENDING))) {
            return fail("encrypted credentials exist without a migration record; nothing was changed")
        }
        if (state != null && state != IN_PROGRESS + sourceHash) {
            return fail("an interrupted migration can't be resumed because the original data changed; nothing was changed")
        }

        try {
            if (!p.edit().putString(KEY_MIGRATION, IN_PROGRESS + sourceHash).commit()) return fail("could not record the migration")
            checkpoint?.invoke("android:in-progress-recorded")

            val editor = p.edit()
            for ((value, key, slot) in listOf(Triple(source[0], KEY_ACTIVE, SLOT_ACTIVE), Triple(source[1], KEY_PENDING, SLOT_PENDING))) {
                if (value == null) editor.remove(key)
                else editor.putString(key, cipher.encrypt(serialize(value).toByteArray(Charsets.UTF_8), slot))
            }
            if (!editor.commit()) return fail("could not write the encrypted credentials")
            checkpoint?.invoke("android:records-written")

            val readBack = listOf(KEY_ACTIVE to SLOT_ACTIVE, KEY_PENDING to SLOT_PENDING).map { (key, slot) ->
                p.getString(key, null)?.let { deserialize(String(cipher.decrypt(it, slot), Charsets.UTF_8)) }
            }
            if (readBack != source) return fail("the encrypted credentials did not verify; migration stays incomplete")
            checkpoint?.invoke("android:verified")

            if (!p.edit().putString(KEY_MIGRATION, VERIFIED).commit()) return fail("could not record the completed migration")
            migrationError = null
            if (source.any { it != null }) {
                BridgeLogger.i("NotificationBridge", "Credentials migrated to Keystore-protected storage; the plaintext original was kept")
            }
            return true
        } catch (e: Exception) {
            // Including a simulated crash in tests. Retried (from the same source) on the next use.
            return fail("migration could not be completed (${e.javaClass.simpleName}); it will be retried")
        }
    }

    private fun fail(reason: String): Boolean {
        migrationError = reason
        BridgeLogger.w("NotificationBridge", "Credential storage: $reason")
        return false
    }

    // --- record contents (only ever stored encrypted) ---------------------------------------

    private fun serialize(pc: TrustedPc): String = JSONObject()
        .put("hosts", JSONArray(pc.hosts))
        .put("port", pc.port)
        .put("fingerprint", pc.certFingerprint)
        .put("deviceId", pc.deviceId)
        .put("secret", pc.sharedSecretBase64)
        .put("pcName", pc.pcName)
        .put("protocolVersion", pc.protocolVersion)
        .toString()

    private fun deserialize(json: String): TrustedPc {
        val o = JSONObject(json)
        val hostsJson = o.getJSONArray("hosts")
        val hosts = (0 until hostsJson.length()).map { hostsJson.getString(it) }
        if (hosts.isEmpty()) throw JSONException("no hosts")
        return TrustedPc(hosts, o.getInt("port"), o.getString("fingerprint"), o.getString("deviceId"),
            o.getString("secret"), o.optString("pcName", ""), o.getInt("protocolVersion"))
    }

    private fun sha256(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    // --- the pre-Phase-3 plaintext layout (read only, as the migration source) ---------------

    private const val LEGACY_PENDING = "pending_"

    private fun readLegacy(p: SharedPreferences, prefix: String): TrustedPc? {
        val hosts = p.getString(prefix + "hosts", null)?.split(',')?.filter { it.isNotBlank() }
            ?: p.getString(prefix + "host", null)?.let { listOf(it) }
            ?: return null
        if (hosts.isEmpty()) return null
        val fingerprint = p.getString(prefix + "fingerprint", null) ?: return null
        val deviceId = p.getString(prefix + "device_id", null) ?: return null
        val secret = p.getString(prefix + "secret", null) ?: return null
        val port = p.getInt(prefix + "port", -1)
        if (port <= 0) return null
        return TrustedPc(hosts, port, fingerprint, deviceId, secret,
            p.getString(prefix + "pc_name", "") ?: "",
            // Entries written before protocol v2 have no version: they are v1.
            p.getInt(prefix + "protocol_version", 1))
    }
}
