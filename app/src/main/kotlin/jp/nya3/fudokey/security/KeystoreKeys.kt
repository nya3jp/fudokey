package jp.nya3.fudokey.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import jp.nya3.fudokey.webauthn.Base64Url
import jp.nya3.fudokey.webauthn.SigningAlgorithm

/** Thrown when no key can be created in secure hardware. */
class KeyGenerationException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** Thrown when the key of a credential can no longer be used: invalidated by the system, or gone. */
class KeyUnusableException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** A new key pair in the Android Keystore. */
class GeneratedKey(
    val alias: String,
    val algorithm: SigningAlgorithm,
    val publicKey: PublicKey,
    val securityLevel: Int,
)

/**
 * The credential keys in the Android Keystore. The private keys never leave it: this object never
 * sees their bytes (S-9), and they can sign only after biometric authentication (S-5, S-6).
 */
object KeystoreKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS_PREFIX = "pk_"
    private const val ML_DSA_87 = "ML-DSA-87"
    private const val ML_DSA_65 = "ML-DSA-65"

    /** The version of [PackageManager.FEATURE_HARDWARE_KEYSTORE] for KeyMint 5, the first with ML-DSA. */
    private const val KEYMINT_5 = 500

    /** Returns the algorithms that the secure hardware of the device supports. */
    fun availableAlgorithms(context: Context): Set<SigningAlgorithm> {
        val supportsMlDsa = Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, KEYMINT_5)
        return if (supportsMlDsa) {
            SigningAlgorithm.entries.toSet()
        } else {
            setOf(SigningAlgorithm.ES384, SigningAlgorithm.ES256)
        }
    }

    /** Returns the JCA name of the signatures of [algorithm], whose output is what WebAuthn expects (design §6.4). */
    fun signatureNameOf(algorithm: SigningAlgorithm): String =
        when (algorithm) {
            SigningAlgorithm.ML_DSA_87 -> ML_DSA_87
            SigningAlgorithm.ML_DSA_65 -> ML_DSA_65
            SigningAlgorithm.ES384 -> "SHA384withECDSA"
            SigningAlgorithm.ES256 -> "SHA256withECDSA"
        }

    fun aliasFor(credentialId: ByteArray): String = ALIAS_PREFIX + Base64Url.encode(credentialId)

    /**
     * Creates a key pair for [algorithm]. ES256 keys are in StrongBox, or in the TEE when the device
     * has no StrongBox. The others are in the TEE, as StrongBox supports no curve but P-256, and no
     * ML-DSA. Throws [KeyGenerationException] if the hardware is not available, and then leaves no key
     * behind.
     */
    fun generate(alias: String, algorithm: SigningAlgorithm): GeneratedKey {
        check(!keyStore().containsAlias(alias)) { "Key alias already in use" }
        if (algorithm == SigningAlgorithm.ES256) {
            try {
                generateKeyPair(alias, algorithm, strongBox = true)
            } catch (e: StrongBoxUnavailableException) {
                generateKeyPair(alias, algorithm, strongBox = false)
            }
        } else {
            generateKeyPair(alias, algorithm, strongBox = false)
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
        val publicKey = keyStore().getCertificate(alias).publicKey
        return GeneratedKey(alias, algorithm, publicKey, securityLevel)
    }

    /**
     * Returns a [Signature] initialized for signing with the key of [alias], which must be a key for
     * [algorithm]. It signs only once [BiometricSigner] authenticates the user. Throws
     * [KeyUnusableException] if the key was invalidated, as by a new biometric enrollment, or does not
     * exist.
     */
    fun initSignature(alias: String, algorithm: SigningAlgorithm): Signature {
        val key = keyStore().getKey(alias, null) as PrivateKey?
            ?: throw KeyUnusableException("No key for the credential")
        return try {
            Signature.getInstance(signatureNameOf(algorithm)).apply { initSign(key) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KeyUnusableException("The key was permanently invalidated", e)
        }
    }

    /** Returns whether the key of [alias] exists and is not invalidated. */
    fun isUsable(alias: String, algorithm: SigningAlgorithm): Boolean =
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

    private fun generateKeyPair(alias: String, algorithm: SigningAlgorithm, strongBox: Boolean) {
        // The parameters of S-5, which must not change.
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
        val keyAlgorithm = when (algorithm) {
            // The name sets the parameters, and ML-DSA takes no digest.
            SigningAlgorithm.ML_DSA_87 -> ML_DSA_87
            SigningAlgorithm.ML_DSA_65 -> ML_DSA_65
            SigningAlgorithm.ES384 -> {
                builder.setAlgorithmParameterSpec(ECGenParameterSpec("secp384r1")).setDigests(KeyProperties.DIGEST_SHA384)
                KeyProperties.KEY_ALGORITHM_EC
            }
            SigningAlgorithm.ES256 -> {
                builder.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256)
                KeyProperties.KEY_ALGORITHM_EC
            }
        }
        try {
            val generator = KeyPairGenerator.getInstance(keyAlgorithm, PROVIDER)
            generator.initialize(builder.build())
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
