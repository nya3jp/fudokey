package jp.nya3.fudokey.provider

import android.app.Activity
import android.content.Intent
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import jp.nya3.fudokey.AppLog
import jp.nya3.fudokey.R
import jp.nya3.fudokey.data.CredentialEntity
import jp.nya3.fudokey.security.BiometricCancelledException
import jp.nya3.fudokey.security.KeyUnusableException
import jp.nya3.fudokey.security.KeystoreKeys
import jp.nya3.fudokey.security.PromptText
import jp.nya3.fudokey.webauthn.AuthenticatorData
import jp.nya3.fudokey.webauthn.CredentialSelection
import jp.nya3.fudokey.webauthn.InvalidRequestException
import jp.nya3.fudokey.webauthn.RequestParser
import jp.nya3.fudokey.webauthn.ResponseJson
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The selection phase of passkey sign-in (design §5.2 steps 2-5). */
class GetPasskeyActivity : ProviderActivity() {
    override suspend fun handleRequest() {
        val result = Intent()
        try {
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(getPasskey())))
        } catch (e: GetCredentialException) {
            PendingIntentHandler.setGetCredentialException(result, e)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Unexpected failure", e)
            PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException())
        }
        setResult(Activity.RESULT_OK, result)
    }

    override fun finishWithCancellation() {
        val result = Intent()
        PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException())
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    /** Returns the assertion response JSON. Throws [GetCredentialException]. */
    private suspend fun getPasskey(): String {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
            ?: throw GetCredentialUnknownException("No request")
        verifier.verifiedOrigin(request.callingAppInfo)
            ?: throw GetCredentialUnknownException("Caller not allowed")
        val credentialId = intent.getByteArrayExtra(EXTRA_CREDENTIAL_ID)
            ?: throw GetCredentialUnknownException("No credential ID")
        val credential = dao.findById(credentialId)
            ?: throw GetCredentialUnknownException("The credential was deleted")
        val option = matchingOption(request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>(), credential)
            ?: throw GetCredentialUnknownException("No request for the credential")
        val clientDataHash = option.clientDataHash
            ?: throw GetCredentialUnknownException("No clientDataHash")
        if (credential.invalidated) throw GetCredentialUnknownException(getString(R.string.error_key_invalidated))
        val signCount = credential.signCount + 1
        if (signCount > AuthenticatorData.MAX_SIGN_COUNT) throw GetCredentialUnknownException("Sign count overflow")

        val authenticatorData = AuthenticatorData.forAssertion(credential.rpId, signCount)
        val signature = sign(credential, authenticatorData + clientDataHash)
        // The response reports the new count only once it is committed (F-G3).
        val updated = try {
            dao.updateSignCount(credential.credentialId, credential.signCount, signCount, System.currentTimeMillis())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Cannot update the sign count", e)
            0
        }
        if (updated != 1) throw GetCredentialUnknownException("Cannot update the sign count")
        return ResponseJson.assertion(credential.credentialId, authenticatorData, signature, credential.userHandle)
    }

    /**
     * Returns the option that requests [credential]: one for its RP that allows it. The begin phase
     * checked this, but the request is checked again as the intent may be stale.
     */
    private fun matchingOption(
        options: List<GetPublicKeyCredentialOption>,
        credential: CredentialEntity,
    ): GetPublicKeyCredentialOption? =
        options.firstOrNull { option ->
            val assertion = try {
                RequestParser.parseAssertion(option.requestJson)
            } catch (e: InvalidRequestException) {
                AppLog.w("Invalid assertion request", e)
                return@firstOrNull false
            }
            assertion.rpId == credential.rpId &&
                CredentialSelection.isAllowed(credential.credentialId, assertion.allowCredentialIds)
        }

    private suspend fun sign(credential: CredentialEntity, data: ByteArray): ByteArray {
        val signature = try {
            withContext(Dispatchers.IO) { KeystoreKeys.initSignature(credential.keystoreAlias, credential.signingAlgorithm) }
        } catch (e: KeyUnusableException) {
            AppLog.w("The key is unusable", e)
            dao.markInvalidated(credential.credentialId)
            throw GetCredentialUnknownException(getString(R.string.error_key_invalidated))
        }
        val text = PromptText(
            title = getString(R.string.prompt_get_title, credential.rpId),
            subtitle = credential.userName.ifEmpty { null },
            negativeButton = getString(android.R.string.cancel),
        )
        return try {
            signer.sign(signature, data, text)
        } catch (e: BiometricCancelledException) {
            throw GetCredentialCancellationException()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Signing failed", e)
            throw GetCredentialUnknownException(getString(R.string.error_biometric))
        }
    }

    companion object {
        /** The ID of the credential of the selected entry: a byte array. */
        const val EXTRA_CREDENTIAL_ID = "jp.nya3.fudokey.extra.CREDENTIAL_ID"
    }
}
