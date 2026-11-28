package com.notificationbridge.app

import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

// Certificate pinning for the PC's self-signed certificate (ADR-009, ADR-012). There is no
// certificate authority: the fingerprint comes from the pairing QR code (out of band) and every
// connection, pairing included, accepts exactly that certificate and nothing else. There is
// deliberately no trust-all mode.
object TlsTrust {

    // A distinct type so a pinned-certificate mismatch can be told apart from ordinary network
    // failures (TransportLifecycle treats it as "re-pair required", PairingClient as "wrong PC").
    class PinMismatchException : CertificateException("Server certificate fingerprint mismatch")

    // Uppercase hex SHA-256 of the certificate's DER encoding.
    fun fingerprint(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        return digest.joinToString("") { "%02X".format(it) }
    }

    // Accepts only the certificate whose fingerprint is exactly `expectedFingerprint`. The TLS
    // handshake fails (before any application data is sent) for any other certificate.
    fun pinnedSocketFactory(expectedFingerprint: String): Pair<SSLSocketFactory, X509TrustManager> {
        val expected = expectedFingerprint.uppercase()
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw CertificateException("Client certificates are not accepted")
            }
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val cert = chain?.firstOrNull()
                    ?: throw CertificateException("No server certificate presented")
                if (!MessageDigest.isEqual(fingerprint(cert).toByteArray(), expected.toByteArray())) {
                    throw PinMismatchException()
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf(trustManager), null)
        return context.socketFactory to trustManager
    }
}
