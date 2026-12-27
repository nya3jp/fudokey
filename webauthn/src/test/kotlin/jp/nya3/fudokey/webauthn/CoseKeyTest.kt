package jp.nya3.fudokey.webauthn

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey
import org.bouncycastle.jce.provider.BouncyCastleProvider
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
    fun encodesEc2KeyWithCanonicalLabels() {
        val generated = generateP256Key()
        // A point whose x has a leading zero byte, to check the fixed length in the whole encoding.
        val x = BigInteger("00" + "ab".repeat(31), 16)
        val key = KeyFactory.getInstance("EC")
            .generatePublic(ECPublicKeySpec(ECPoint(x, generated.w.affineY), generated.params)) as ECPublicKey

        val encoded = CoseKey.encode(SigningAlgorithm.ES256, key)

        val expected = byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20) +
            CoseKey.toCoordinate(x, 32) + byteArrayOf(0x22, 0x58, 0x20) + CoseKey.toCoordinate(key.w.affineY, 32)
        assertArrayEquals(expected, encoded)
        assertEquals(0, encoded[10].toInt())
    }

    @Test
    fun rejectsKeysOfOtherAlgorithms() {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val key = generator.generateKeyPair().public as ECPublicKey
        assertThrows(IllegalArgumentException::class.java) { CoseKey.encode(SigningAlgorithm.ES256, key) }
    }

    @Test
    fun encodesP384Key() {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val key = generator.generateKeyPair().public as ECPublicKey

        // {1: 2, 3: -35, -1: 2, -2: x (48 bytes), -3: y (48 bytes)}
        val expected = byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21, 0x58, 0x30) +
            CoseKey.toCoordinate(key.w.affineX, 48) + byteArrayOf(0x22, 0x58, 0x30) + CoseKey.toCoordinate(key.w.affineY, 48)
        assertArrayEquals(expected, CoseKey.encode(SigningAlgorithm.ES384, key))
    }

    @Test
    fun encodesMlDsaKeys() {
        // {1: 7, 3: alg, -1: pub}, with pub of 1952 or 2592 bytes.
        val headers = mapOf(
            SigningAlgorithm.ML_DSA_65 to byteArrayOf(0xa3.toByte(), 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0.toByte()),
            SigningAlgorithm.ML_DSA_87 to byteArrayOf(0xa3.toByte(), 0x01, 0x07, 0x03, 0x38, 0x31, 0x20, 0x59, 0x0a, 0x20),
        )
        for ((algorithm, header) in headers) {
            val key = generateMlDsaKey(algorithm.name.replace('_', '-'))
            assertArrayEquals(header + key.publicData, CoseKey.encode(algorithm, key))
        }
    }

    @Test
    fun rejectsMlDsaKeysOfOtherParameters() {
        for (name in listOf("ML-DSA-44", "ML-DSA-87")) {
            val key = generateMlDsaKey(name)
            assertThrows(name, IllegalArgumentException::class.java) { CoseKey.encode(SigningAlgorithm.ML_DSA_65, key) }
        }
        val key = generateMlDsaKey("ML-DSA-65")
        assertThrows(IllegalArgumentException::class.java) { CoseKey.encode(SigningAlgorithm.ML_DSA_87, key) }
    }

    private fun generateMlDsaKey(name: String): MLDSAPublicKey =
        KeyPairGenerator.getInstance(name, BouncyCastleProvider()).generateKeyPair().public as MLDSAPublicKey

    private fun generateP256Key(): ECPublicKey {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return generator.generateKeyPair().public as ECPublicKey
    }
}
