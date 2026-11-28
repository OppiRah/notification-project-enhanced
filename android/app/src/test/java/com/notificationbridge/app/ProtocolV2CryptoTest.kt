package com.notificationbridge.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// The same fixed vectors as the PC's PairingCryptoTests (computed independently from the
// documented encoding), so phone and PC provably compute identical proofs.
class ProtocolV2CryptoTest {

    private fun fill(length: Int, start: Int) = ByteArray(length) { ((start + it) % 256).toByte() }
    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private val token = fill(32, 1)
    private val sessionId = fill(16, 101)
    private val fingerprint = fill(32, 201)
    private val secret = fill(32, 51)
    private val serverNonce = fill(32, 150)
    private val clientNonce = fill(32, 180)

    @Test
    fun `encoding is length-prefixed big-endian`() {
        assertEquals("0000000241420000000201020000000103", hex(ProtocolV2.encode("AB", byteArrayOf(1, 2), byteArrayOf(3))))
    }

    @Test
    fun `encoding is unambiguous`() {
        assertNotEquals(hex(ProtocolV2.encode("L", byteArrayOf(1, 2), byteArrayOf(3))), hex(ProtocolV2.encode("L", byteArrayOf(1), byteArrayOf(2, 3))))
    }

    @Test
    fun `proofs match the cross-platform vectors`() {
        assertEquals("2ab6b4e093ecdcd92e0d5bde8d335e3d660a53131e232d57ba4e1928ceedcc52",
            hex(ProtocolV2.pairRequestProof(token, sessionId, "device-1", fingerprint)))
        assertEquals("ad36deab6e333afd0bd14e73f550ac7a88d4861acab6e31525184b533aac759f",
            hex(ProtocolV2.pairResponseProof(token, sessionId, "device-1", fingerprint, secret)))
        assertEquals("1ec8e9e9007961459b8f22e876935f6606d818706fee535e5bdb650305314f12",
            hex(ProtocolV2.pairConfirmProof(secret, "device-1", sessionId)))
        assertEquals("c674d70803e27ebedc44dd30d177aaaf95cc4ca448c58afb29dcfe567907f4e6",
            hex(ProtocolV2.authProof(secret, "device-1", serverNonce, clientNonce, fingerprint)))
    }

    @Test
    fun `proof comparison rejects null and wrong lengths`() {
        val proof = ProtocolV2.pairConfirmProof(secret, "d", sessionId)
        assertTrue(ProtocolV2.proofMatches(proof, proof.copyOf()))
        assertFalse(ProtocolV2.proofMatches(proof, null))
        assertFalse(ProtocolV2.proofMatches(proof, proof.copyOf(31)))
    }

    @Test
    fun `fingerprint hex round-trips and groups like the PC`() {
        val bytes = ByteArray(32) { it.toByte() }
        val hex = ProtocolV2.fingerprintHex(bytes)
        assertEquals(bytes.toList(), ProtocolV2.fingerprintBytes(hex).toList())
        val groups = ProtocolV2.groupedFingerprint(bytes).split(' ')
        assertEquals(16, groups.size)
        assertEquals("0001", groups.first())
        assertEquals("1E1F", groups.last())
    }
}
