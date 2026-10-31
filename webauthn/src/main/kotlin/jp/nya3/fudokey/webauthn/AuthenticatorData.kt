package jp.nya3.fudokey.webauthn

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.UUID

/** Builds authenticator data (WebAuthn §6.1, design §6.1). */
object AuthenticatorData {
    const val FLAG_UP = 0x01
    const val FLAG_UV = 0x04
    const val FLAG_AT = 0x40

    /** The flags of registrations: UP, UV and AT. BE and BS are 0, as the keys never leave the device. */
    const val FLAGS_REGISTRATION = FLAG_UP or FLAG_UV or FLAG_AT

    /** The flags of assertions: UP and UV. */
    const val FLAGS_ASSERTION = FLAG_UP or FLAG_UV

    /** The AAGUID of this authenticator: a random UUID, fixed for the app. */
    val AAGUID: UUID = UUID.fromString("cc904004-3273-4873-b802-46a65754e05e")

    const val MAX_SIGN_COUNT = 0xffff_ffffL

    private const val MAX_CREDENTIAL_ID_LENGTH = 1023

    /** Returns the authenticator data of a new credential, with sign count 0 and the attested credential data. */
    fun forRegistration(rpId: String, credentialId: ByteArray, coseKey: ByteArray): ByteArray {
        require(credentialId.isNotEmpty() && credentialId.size <= MAX_CREDENTIAL_ID_LENGTH)
        val out = ByteArrayOutputStream()
        writeHeader(out, rpId, FLAGS_REGISTRATION, signCount = 0)
        out.write(uuidBytes(AAGUID))
        out.write(credentialId.size ushr 8)
        out.write(credentialId.size and 0xff)
        out.write(credentialId)
        out.write(coseKey)
        return out.toByteArray()
    }

    /** Returns the authenticator data of an assertion with [signCount], which must fit in 32 bits. */
    fun forAssertion(rpId: String, signCount: Long): ByteArray {
        val out = ByteArrayOutputStream()
        writeHeader(out, rpId, FLAGS_ASSERTION, signCount)
        return out.toByteArray()
    }

    private fun writeHeader(out: ByteArrayOutputStream, rpId: String, flags: Int, signCount: Long) {
        require(signCount in 0..MAX_SIGN_COUNT) { "Sign count out of range" }
        out.write(MessageDigest.getInstance("SHA-256").digest(rpId.toByteArray(Charsets.UTF_8)))
        out.write(flags)
        for (shift in intArrayOf(24, 16, 8, 0)) out.write((signCount ushr shift).toInt() and 0xff)
    }

    private fun uuidBytes(uuid: UUID): ByteArray {
        val bytes = ByteArray(16)
        for (i in 0 until 8) {
            bytes[i] = (uuid.mostSignificantBits ushr (56 - 8 * i)).toByte()
            bytes[8 + i] = (uuid.leastSignificantBits ushr (56 - 8 * i)).toByte()
        }
        return bytes
    }
}
