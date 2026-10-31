package jp.nya3.fudokey.webauthn

import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AuthenticatorDataTest {
    private val rpIdHash = MessageDigest.getInstance("SHA-256").digest("example.com".toByteArray())

    @Test
    fun assertionHasRpIdHashFlagsAndSignCount() {
        val data = AuthenticatorData.forAssertion("example.com", signCount = 0x01020304)

        assertEquals(37, data.size)
        assertArrayEquals(rpIdHash, data.copyOfRange(0, 32))
        assertEquals(0x05, data[32].toInt())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), data.copyOfRange(33, 37))
    }

    @Test
    fun assertionEncodesMaximumSignCount() {
        val data = AuthenticatorData.forAssertion("example.com", AuthenticatorData.MAX_SIGN_COUNT)
        assertArrayEquals(ByteArray(4) { -1 }, data.copyOfRange(33, 37))
    }

    @Test
    fun rejectsSignCountOutOfRange() {
        assertThrows(IllegalArgumentException::class.java) {
            AuthenticatorData.forAssertion("example.com", AuthenticatorData.MAX_SIGN_COUNT + 1)
        }
        assertThrows(IllegalArgumentException::class.java) { AuthenticatorData.forAssertion("example.com", -1) }
    }

    @Test
    fun registrationHasAttestedCredentialData() {
        val credentialId = ByteArray(300) { it.toByte() }
        val coseKey = byteArrayOf(0xa0.toByte())

        val data = AuthenticatorData.forRegistration("example.com", credentialId, coseKey)

        assertArrayEquals(rpIdHash, data.copyOfRange(0, 32))
        // UP | UV | AT, with BE and BS 0.
        assertEquals(0x45, data[32].toInt())
        assertArrayEquals(ByteArray(4), data.copyOfRange(33, 37))
        assertArrayEquals(
            "cc90400432734873b80246a65754e05e".chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
            data.copyOfRange(37, 53),
        )
        assertArrayEquals(byteArrayOf(0x01, 0x2c), data.copyOfRange(53, 55))
        assertArrayEquals(credentialId, data.copyOfRange(55, 355))
        assertArrayEquals(coseKey, data.copyOfRange(355, data.size))
    }

    @Test
    fun rejectsInvalidCredentialIdLengths() {
        assertThrows(IllegalArgumentException::class.java) {
            AuthenticatorData.forRegistration("example.com", ByteArray(0), byteArrayOf())
        }
        assertThrows(IllegalArgumentException::class.java) {
            AuthenticatorData.forRegistration("example.com", ByteArray(1024), byteArrayOf())
        }
    }
}
