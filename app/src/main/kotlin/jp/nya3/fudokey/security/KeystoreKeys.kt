package jp.nya3.fudokey.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import jp.nya3.fudokey.webauthn.Base64Url
import jp.nya3.fudokey.webauthn.CredentialAlgorithm

/** Thrown when no key can be created in secure hardware. */
class KeyGenerationException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** Thrown when the key of a credential can no longer be used: invalidated by the system, or gone. */
class KeyUnusableException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** A new key pair of [algorithm] in the Android Keystore. */
class GeneratedKey(
    val alias: String,
    val algorithm: CredentialAlgorithm,
    val publicKey: ECPublicKey,
    val securityLevel: Int,
)

/**
 * The credential keys in the Android Keystore. The private keys never leave it: this object never
 * sees their bytes (S-9), and they can sign only after biometric authentication (S-5, S-6).
 */
object KeystoreKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS_PREFIX = "pk_"

    fun aliasFor(credentialId: ByteArray): String = ALIAS_PREFIX + Base64Url.encode(credentialId)

    /**
     * Creates a key pair of [algorithm]: for ES256 in StrongBox, or in the TEE when the device has no
     * StrongBox, and for ES384 in the TEE, since StrongBox supports no curve but P-256 (the framework
     * rejects others for it). Throws [KeyGenerationException] if no secure hardware is available, and
     * then leaves no key behind.
     */
    fun generate(alias: String, algorithm: CredentialAlgorithm): GeneratedKey {
        check(!keyStore().containsAlias(alias)) { "Key alias already in use" }
        when (algorithm) {
            CredentialAlgorithm.ES256 ->
                try {
                    generateKeyPair(alias, algorithm, strongBox = true)
                } catch (e: StrongBoxUnavailableException) {
                    generateKeyPair(alias, algorithm, strongBox = false)
                }
            CredentialAlgorithm.ES384 -> generateKeyPair(alias, algorithm, strongBox = false)
        }
        val securityLevel = try {
            securityLevel(alias)
        } catch (e: Exception) {
            delete(alias)
            throw KeyGenerationException("Cannot read the key info", e)
        }
        if (securityLevel != KeyProperties.SECURITY_LEVEL_STRONGBOX &&
            securityLevel != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        ) {
            delete(alias)
            throw KeyGenerationException("The key is not in secure hardware: security level $securityLevel")
        }
        val publicKey = keyStore().getCertificate(alias).publicKey as ECPublicKey
        return GeneratedKey(alias, algorithm, publicKey, securityLevel)
    }

    /**
     * Returns a [Signature] of [algorithm] initialized for signing with the key of [alias], which
     * signs only once [BiometricSigner] authenticates the user. Throws [KeyUnusableException] if the
     * key was invalidated, as by a new biometric enrollment, or does not exist.
     */
    fun initSignature(alias: String, algorithm: CredentialAlgorithm): Signature {
        val key = keyStore().getKey(alias, null) as PrivateKey?
            ?: throw KeyUnusableException("No key for the credential")
        return try {
            Signature.getInstance(algorithm.signatureAlgorithm).apply { initSign(key) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KeyUnusableException("The key was permanently invalidated", e)
        }
    }

    /** Returns whether the key of [alias] exists and is not invalidated. */
    fun isUsable(alias: String, algorithm: CredentialAlgorithm): Boolean =
        try {
            initSignature(alias, algorithm)
            true
        } catch (e: KeyUnusableException) {
            false
        }

    /** Deletes the key of [alias]. Does nothing if there is no such key. */
    fun delete(alias: String) {
        keyStore().deleteEntry(alias)
    }

    private fun generateKeyPair(alias: String, algorithm: CredentialAlgorithm, strongBox: Boolean) {
        // The parameters of S-5, which must not change.
        val digest = when (algorithm) {
            CredentialAlgorithm.ES256 -> KeyProperties.DIGEST_SHA256
            CredentialAlgorithm.ES384 -> KeyProperties.DIGEST_SHA384
        }
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(algorithm.curveName))
            .setDigests(digest)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        try {
            generator.initialize(spec)
            generator.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            throw e
        } catch (e: Exception) {
            delete(alias)
            throw KeyGenerationException("Cannot create the key", e)
        }
    }

    private fun securityLevel(alias: String): Int {
        val key = keyStore().getKey(alias, null) as PrivateKey
        return KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java).securityLevel
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
}
