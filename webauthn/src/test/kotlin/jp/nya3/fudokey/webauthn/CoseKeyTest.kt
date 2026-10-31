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
import org.junit.Assert.assertThrows
import org.junit.Test

class CoseKeyTest {
    @Test
    fun coordinateWithSignByteIsTruncatedTo32Bytes() {
        // The top bit is set, so BigInteger.toByteArray() adds a leading 0x00.
        val n = BigInteger("ff" + "11".repeat(31), 16)
        assertEquals(33, n.toByteArray().size)
        assertArrayEquals(n.toByteArray().copyOfRange(1, 33), CoseKey.toCoordinate(n))
    }

    @Test
    fun shortCoordinateIsPaddedWithLeadingZeros() {
        val n = BigInteger("00" + "7f" + "22".repeat(30), 16)
        assertEquals(31, n.toByteArray().size)
        val coordinate = CoseKey.toCoordinate(n)
        assertEquals(32, coordinate.size)
        assertEquals(0, coordinate[0].toInt())
        assertArrayEquals(n.toByteArray(), coordinate.copyOfRange(1, 32))
    }

    @Test
    fun zeroIs32ZeroBytes() {
        assertArrayEquals(ByteArray(32), CoseKey.toCoordinate(BigInteger.ZERO))
    }

    @Test
    fun rejectsCoordinatesLongerThan32Bytes() {
        assertThrows(IllegalArgumentException::class.java) { CoseKey.toCoordinate(BigInteger.ONE.shiftLeft(256)) }
        assertThrows(IllegalArgumentException::class.java) { CoseKey.toCoordinate(BigInteger.valueOf(-1)) }
    }

    @Test
    fun encodesEc2KeyWithCanonicalLabels() {
        val generated = generateP256Key()
        // A point whose x has a leading zero byte, to check the fixed length in the whole encoding.
        val x = BigInteger("00" + "ab".repeat(31), 16)
        val key = KeyFactory.getInstance("EC")
            .generatePublic(ECPublicKeySpec(ECPoint(x, generated.w.affineY), generated.params)) as ECPublicKey

        val encoded = CoseKey.encodeEs256(key)

        val expected = byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20) +
            CoseKey.toCoordinate(x) + byteArrayOf(0x22, 0x58, 0x20) + CoseKey.toCoordinate(key.w.affineY)
        assertArrayEquals(expected, encoded)
        assertEquals(0, encoded[10].toInt())
    }

    @Test
    fun rejectsKeysNotOnP256() {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val key = generator.generateKeyPair().public as ECPublicKey
        assertThrows(IllegalArgumentException::class.java) { CoseKey.encodeEs256(key) }
    }

    private fun generateP256Key(): ECPublicKey {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return generator.generateKeyPair().public as ECPublicKey
    }
}
