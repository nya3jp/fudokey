package jp.nya3.fudokey.webauthn

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class CoseKeyTest {
    @Test
    fun coordinateWithSignByteIsTruncatedTo32Bytes() {
        // The top bit is set, so BigInteger.toByteArray() adds a leading 0x00.
        val n = BigInteger("ff" + "11".repeat(31), 16)
        assertEquals(33, n.toByteArray().size)
        assertArrayEquals(n.toByteArray().copyOfRange(1, 33), CoseKey.toCoordinate(n, 32))
    }

    @Test
    fun shortCoordinateIsPaddedWithLeadingZeros() {
        val n = BigInteger("00" + "7f" + "22".repeat(30), 16)
        assertEquals(31, n.toByteArray().size)
        val coordinate = CoseKey.toCoordinate(n, 32)
        assertEquals(32, coordinate.size)
        assertEquals(0, coordinate[0].toInt())
        assertArrayEquals(n.toByteArray(), coordinate.copyOfRange(1, 32))
    }

    @Test
    fun zeroIs32ZeroBytes() {
        assertArrayEquals(ByteArray(32), CoseKey.toCoordinate(BigInteger.ZERO, 32))
    }

    @Test
    fun rejectsCoordinatesLongerThan32Bytes() {
        assertThrows(IllegalArgumentException::class.java) { CoseKey.toCoordinate(BigInteger.ONE.shiftLeft(256), 32) }
        assertThrows(IllegalArgumentException::class.java) { CoseKey.toCoordinate(BigInteger.valueOf(-1), 32) }
    }

    @Test
    fun encodesEs256KeyWithCanonicalLabels() {
        val generated = generateKey("secp256r1")
        // A point whose x has a leading zero byte, to check the fixed length in the whole encoding.
        val x = BigInteger("00" + "ab".repeat(31), 16)
        val key = keyWithX(generated, x)

        val encoded = CoseKey.encode(key, CredentialAlgorithm.ES256)

        val expected = byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20) +
            CoseKey.toCoordinate(x, 32) + byteArrayOf(0x22, 0x58, 0x20) + CoseKey.toCoordinate(key.w.affineY, 32)
        assertArrayEquals(expected, encoded)
        assertEquals(0, encoded[10].toInt())
    }

    @Test
    fun encodesEs384KeyWithCanonicalLabels() {
        val generated = generateKey("secp384r1")
        val x = BigInteger("00" + "cd".repeat(47), 16)
        val key = keyWithX(generated, x)

        val encoded = CoseKey.encode(key, CredentialAlgorithm.ES384)

        // alg -35 is 0x38 0x22, crv 2, and the coordinates are byte strings of 48 bytes (0x58 0x30).
        val expected = byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21, 0x58, 0x30) +
            CoseKey.toCoordinate(x, 48) + byteArrayOf(0x22, 0x58, 0x30) + CoseKey.toCoordinate(key.w.affineY, 48)
        assertArrayEquals(expected, encoded)
        assertEquals(0, encoded[11].toInt())
    }

    @Test
    fun rejectsKeysNotOnTheCurveOfTheAlgorithm() {
        val p256 = generateKey("secp256r1")
        val p384 = generateKey("secp384r1")
        assertThrows(IllegalArgumentException::class.java) { CoseKey.encode(p384, CredentialAlgorithm.ES256) }
        assertThrows(IllegalArgumentException::class.java) { CoseKey.encode(p256, CredentialAlgorithm.ES384) }
    }

    @Test
    fun algorithmsMatchTheirCoseIdentifiers() {
        assertEquals(CredentialAlgorithm.ES256, CredentialAlgorithm.fromCoseAlgorithm(-7))
        assertEquals(CredentialAlgorithm.ES384, CredentialAlgorithm.fromCoseAlgorithm(-35))
        assertNull(CredentialAlgorithm.fromCoseAlgorithm(-257))
        assertEquals(32, CredentialAlgorithm.ES256.coordinateSize)
        assertEquals(48, CredentialAlgorithm.ES384.coordinateSize)
    }

    /** Returns a key with the curve of [generated] and the point (x, y of [generated]), which need not be on the curve. */
    private fun keyWithX(generated: ECPublicKey, x: BigInteger): ECPublicKey =
        KeyFactory.getInstance("EC")
            .generatePublic(ECPublicKeySpec(ECPoint(x, generated.w.affineY), generated.params)) as ECPublicKey

    private fun generateKey(curve: String): ECPublicKey {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec(curve))
        return generator.generateKeyPair().public as ECPublicKey
    }
}
