package com.notificationbridge.app

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// Protocol v2 proofs (PROTOCOL.md section 10), byte-for-byte identical to the PC's PairingCrypto:
//
//   proof = HMAC-SHA256(key, enc(label) || enc(field1) || enc(field2) || ...)
//   enc(x) = uint32 big-endian length of x in bytes || x
//
// The label is ASCII; session id, fingerprint (32 raw SHA-256 bytes of the certificate DER, not
// hex), nonces and secret are raw bytes; the device id is UTF-8. Comparisons are constant-time
// (MessageDigest.isEqual). Cross-checked against fixed test vectors shared with the PC tests.
object ProtocolV2 {
    const val VERSION = 2

    const val PAIR_REQUEST_LABEL = "NB2-PAIR-REQ"
    const val PAIR_RESPONSE_LABEL = "NB2-PAIR-RESP"
    const val PAIR_CONFIRM_LABEL = "NB2-PAIR-OK"
    const val AUTH_LABEL = "NB2-AUTH"

    const val SESSION_ID_BYTES = 16
    const val TOKEN_BYTES = 32
    const val SECRET_BYTES = 32
    const val NONCE_BYTES = 32
    const val FINGERPRINT_BYTES = 32
    const val PROOF_BYTES = 32

    fun encode(label: String, vararg fields: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (part in listOf(label.toByteArray(Charsets.US_ASCII)) + fields.toList()) {
            out.write(ByteBuffer.allocate(4).putInt(part.size).array())
            out.write(part)
        }
        return out.toByteArray()
    }

    fun mac(key: ByteArray, label: String, vararg fields: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(encode(label, *fields))
    }

    fun proofMatches(expected: ByteArray, actual: ByteArray?): Boolean =
        actual != null && actual.size == expected.size && MessageDigest.isEqual(expected, actual)

    fun pairRequestProof(token: ByteArray, sessionId: ByteArray, deviceId: String, fingerprint: ByteArray) =
        mac(token, PAIR_REQUEST_LABEL, sessionId, deviceId.toByteArray(Charsets.UTF_8), fingerprint)

    fun pairResponseProof(token: ByteArray, sessionId: ByteArray, deviceId: String, fingerprint: ByteArray, secret: ByteArray) =
        mac(token, PAIR_RESPONSE_LABEL, sessionId, deviceId.toByteArray(Charsets.UTF_8), fingerprint, secret)

    fun pairConfirmProof(secret: ByteArray, deviceId: String, sessionId: ByteArray) =
        mac(secret, PAIR_CONFIRM_LABEL, deviceId.toByteArray(Charsets.UTF_8), sessionId)

    fun authProof(secret: ByteArray, deviceId: String, serverNonce: ByteArray, clientNonce: ByteArray, fingerprint: ByteArray) =
        mac(secret, AUTH_LABEL, deviceId.toByteArray(Charsets.UTF_8), serverNonce, clientNonce, fingerprint)

    // Fingerprints are stored as uppercase hex (TlsTrust.fingerprint); proofs use the raw bytes.
    fun fingerprintBytes(hex: String): ByteArray {
        require(hex.length == FINGERPRINT_BYTES * 2) { "fingerprint must be 64 hex characters" }
        return ByteArray(FINGERPRINT_BYTES) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    fun fingerprintHex(bytes: ByteArray): String = bytes.joinToString("") { "%02X".format(it) }

    // Groups of four hex digits, matching what the PC shows next to its QR code.
    fun groupedFingerprint(bytes: ByteArray): String = fingerprintHex(bytes).chunked(4).joinToString(" ")
}
