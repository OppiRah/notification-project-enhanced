package com.notificationbridge.app

import java.net.URLDecoder
import java.util.Base64

// The pairing QR code's text (PROTOCOL.md section 10.1), parsed with exactly the PC's rules
// (PairingQrPayload.cs):
//
//   nbpair:?v=2&n=<name>&h=<ipv4>[,<ipv4>...]&p=<port>&fp=<b64url>&s=<b64url>&t=<b64url>
//
// Strict: the prefix must match, every key exactly once, no unknown keys, version exactly 2,
// 1-4 dotted-decimal IPv4 hosts, port 1-65535, fp 32 / s 16 / t 32 bytes of unpadded base64url,
// name 1-64 characters. The token is authorization material and is never logged or displayed.
class PairingQr private constructor(
    val pcName: String,
    val hosts: List<String>,
    val port: Int,
    val fingerprint: ByteArray,
    val sessionId: ByteArray,
    val token: ByteArray,
) {
    val fingerprintHex: String get() = ProtocolV2.fingerprintHex(fingerprint)

    // Never print the token.
    override fun toString() = "PairingQr(pcName=$pcName, hosts=$hosts, port=$port, fingerprint=$fingerprintHex)"

    sealed class Result {
        data class Valid(val qr: PairingQr) : Result()
        data class Invalid(val reason: String) : Result()
    }

    companion object {
        const val PREFIX = "nbpair:?"
        const val MAX_LENGTH = 1024
        const val MAX_NAME_LENGTH = 64
        const val MAX_HOSTS = 4
        private val KEYS = listOf("v", "n", "h", "p", "fp", "s", "t")
        private val BASE64URL = Regex("^[A-Za-z0-9_-]+$")

        fun parse(text: String?): Result {
            if (text.isNullOrEmpty() || text.length > MAX_LENGTH || !text.startsWith(PREFIX)) {
                return Result.Invalid("not a Notification Bridge pairing code")
            }

            val values = HashMap<String, String>()
            for (pair in text.substring(PREFIX.length).split('&')) {
                val eq = pair.indexOf('=')
                if (eq <= 0) return Result.Invalid("malformed field")
                val key = pair.substring(0, eq)
                if (key !in KEYS) return Result.Invalid("unknown field '$key'")
                if (values.put(key, pair.substring(eq + 1)) != null) return Result.Invalid("duplicate field '$key'")
            }
            KEYS.firstOrNull { it !in values }?.let { return Result.Invalid("missing field '$it'") }

            if (values["v"] != ProtocolV2.VERSION.toString()) {
                return Result.Invalid("unsupported pairing version '${values["v"]}': update the app")
            }

            val name = try {
                // URLDecoder treats '+' as space; the PC never emits '+' (it percent-encodes it).
                URLDecoder.decode(values.getValue("n").replace("+", "%2B"), "UTF-8")
            } catch (e: IllegalArgumentException) {
                return Result.Invalid("malformed PC name")
            }
            if (name.isBlank() || name.length > MAX_NAME_LENGTH) return Result.Invalid("PC name must be 1-64 characters")

            val hosts = values.getValue("h").split(',')
            if (hosts.size !in 1..MAX_HOSTS || !hosts.all(::isIpv4Literal)) {
                return Result.Invalid("hosts must be 1-4 IPv4 addresses")
            }

            val portText = values.getValue("p")
            val port = if (portText.isNotEmpty() && portText.all { it in '0'..'9' } && portText.length <= 5) portText.toInt() else -1
            if (port !in 1..65535) return Result.Invalid("port out of range")

            val fingerprint = fromBase64Url(values.getValue("fp"))
            val sessionId = fromBase64Url(values.getValue("s"))
            val token = fromBase64Url(values.getValue("t"))
            if (fingerprint == null || sessionId == null || token == null) return Result.Invalid("malformed binary field")
            if (fingerprint.size != ProtocolV2.FINGERPRINT_BYTES) return Result.Invalid("fingerprint must be 32 bytes")
            if (sessionId.size != ProtocolV2.SESSION_ID_BYTES) return Result.Invalid("session id must be 16 bytes")
            if (token.size != ProtocolV2.TOKEN_BYTES) return Result.Invalid("token must be 32 bytes")

            return Result.Valid(PairingQr(name, hosts, port, fingerprint, sessionId, token))
        }

        // Dotted-decimal only: four 0-255 parts, no leading zeros, no host names.
        internal fun isIpv4Literal(host: String): Boolean {
            val parts = host.split('.')
            if (parts.size != 4) return false
            return parts.all { part ->
                part.length in 1..3 && part.all { it in '0'..'9' } && !(part.length > 1 && part[0] == '0') && part.toInt() <= 255
            }
        }

        private fun fromBase64Url(text: String): ByteArray? {
            if (!BASE64URL.matches(text) || text.length % 4 == 1) return null
            return try {
                Base64.getUrlDecoder().decode(text)
            } catch (e: IllegalArgumentException) {
                null
            }
        }
    }
}
