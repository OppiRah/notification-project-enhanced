package com.notificationbridge.app

import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import javax.imageio.ImageIO
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// pc-pairing-qr.png was rendered by QRCoder 1.8.1 with the PC app's settings (ECC level M,
// 8 pixels per module) from the synthetic payload in pc-pairing-qr.txt. The phone's QR library
// must decode it to exactly that text, and the phone's parser must accept it. (The PC tests check
// that PairingQrPayload.Build() produces the same text for the same inputs.)
class QrRenderingInteropTest {

    private fun resource(name: String) = javaClass.classLoader!!.getResourceAsStream(name)!!

    @Test
    fun `the PC's rendered QR code decodes with ZXing and parses`() {
        val expected = resource("pc-pairing-qr.txt").bufferedReader().readText()
        val image = ImageIO.read(resource("pc-pairing-qr.png"))
        val pixels = IntArray(image.width * image.height)
        image.getRGB(0, 0, image.width, image.height, pixels, 0, image.width)

        val decoded = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(image.width, image.height, pixels)))).text

        assertEquals(expected, decoded)
        val qr = (PairingQr.parse(decoded) as PairingQr.Result.Valid).qr
        assertEquals("Test PC", qr.pcName)
        assertEquals(listOf("192.168.1.20", "10.0.0.5"), qr.hosts)
        assertTrue(qr.token.contentEquals(ByteArray(32) { it.toByte() }))
    }
}
