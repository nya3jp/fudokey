package jp.nya3.fudokey.security

import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.Signature
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/** Thrown when the user dismisses the biometric prompt. */
class BiometricCancelledException : Exception("The user cancelled the biometric prompt")

/** Thrown when biometric authentication ends without success, as on a lockout, for a reason other than the user. */
class BiometricFailedException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The text of a biometric prompt. */
class PromptText(val title: CharSequence, val subtitle: CharSequence?, val negativeButton: CharSequence)

/**
 * Shows biometric prompts on [activity], which must be resumed. Only a strong biometric is
 * accepted, never the device credential (S-6).
 */
class BiometricSigner(private val activity: FragmentActivity) {
    /**
     * Signs [data] with [signature], initialized with a Keystore key that requires authentication,
     * bound to the prompt as its CryptoObject. The signature is computed in the success callback of
     * the prompt, and nowhere else (S-6).
     *
     * Throws [BiometricCancelledException] or [BiometricFailedException]. When the coroutine is
     * cancelled, the prompt is dismissed.
     */
    suspend fun sign(signature: Signature, data: ByteArray, text: PromptText): ByteArray =
        authenticate(text, BiometricPrompt.CryptoObject(signature)) { result ->
            val authenticated = checkNotNull(result.cryptoObject?.signature) { "No signature in the result" }
            authenticated.update(data)
            authenticated.sign()
        }

    /**
     * Authenticates the user without unlocking any key, to confirm a destructive action. Throws
     * [BiometricCancelledException] or [BiometricFailedException].
     */
    suspend fun confirmUser(text: PromptText) {
        authenticate(text, cryptoObject = null) {}
    }

    private suspend fun <T> authenticate(
        text: PromptText,
        cryptoObject: BiometricPrompt.CryptoObject?,
        onSuccess: (BiometricPrompt.AuthenticationResult) -> T,
    ): T = suspendCancellableCoroutine { continuation ->
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (result.authenticationType != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC) {
                    continuation.resumeWithException(BiometricFailedException("Not a biometric authentication"))
                    return
                }
                val value = try {
                    onSuccess(result)
                } catch (e: Exception) {
                    // As a SignatureException, or a ProviderException from the Keystore.
                    continuation.resumeWithException(BiometricFailedException("Cannot complete the operation", e))
                    return
                }
                continuation.resume(value)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val error = when (errorCode) {
                    BiometricPrompt.ERROR_USER_CANCELED,
                    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                    BiometricPrompt.ERROR_CANCELED,
                    -> BiometricCancelledException()
                    else -> BiometricFailedException("Biometric error $errorCode")
                }
                if (continuation.isActive) continuation.resumeWithException(error)
            }

            // A rejected attempt: the prompt stays up for another one, so this ends nothing.
            override fun onAuthenticationFailed() {}
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(text.title)
            .setSubtitle(text.subtitle)
            .setNegativeButtonText(text.negativeButton)
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        if (cryptoObject == null) prompt.authenticate(info) else prompt.authenticate(info, cryptoObject)
        continuation.invokeOnCancellation { prompt.cancelAuthentication() }
    }
}
