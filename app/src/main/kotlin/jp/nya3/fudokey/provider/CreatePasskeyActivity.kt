package jp.nya3.fudokey.provider

import android.app.Activity
import android.content.Intent
import androidx.biometric.BiometricManager
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import java.security.SecureRandom
import java.security.Signature
import jp.nya3.fudokey.AppLog
import jp.nya3.fudokey.R
import jp.nya3.fudokey.data.CredentialEntity
import jp.nya3.fudokey.security.BiometricCancelledException
import jp.nya3.fudokey.security.BiometricFailedException
import jp.nya3.fudokey.security.GeneratedKey
import jp.nya3.fudokey.security.KeyGenerationException
import jp.nya3.fudokey.security.KeystoreKeys
import jp.nya3.fudokey.security.PromptText
import jp.nya3.fudokey.webauthn.AttestationObject
import jp.nya3.fudokey.webauthn.AuthenticatorData
import jp.nya3.fudokey.webauthn.CoseKey
import jp.nya3.fudokey.webauthn.CreationRequest
import jp.nya3.fudokey.webauthn.CredentialSelection
import jp.nya3.fudokey.webauthn.InvalidRequestException
import jp.nya3.fudokey.webauthn.RequestParser
import jp.nya3.fudokey.webauthn.ResponseJson
import jp.nya3.fudokey.webauthn.SigningAlgorithm
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** The selection phase of passkey creation (design §5.1 steps 2-7). */
class CreatePasskeyActivity : ProviderActivity() {
    override suspend fun handleRequest() {
        val result = Intent()
        try {
            PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(createPasskey()))
        } catch (e: CreateCredentialException) {
            PendingIntentHandler.setCreateCredentialException(result, e)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Unexpected failure", e)
            PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException())
        }
        setResult(Activity.RESULT_OK, result)
    }

    override fun finishWithCancellation() {
        val result = Intent()
        PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException())
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    /** Returns the registration response JSON. Throws [CreateCredentialException]. */
    private suspend fun createPasskey(): String {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
            ?: throw CreateCredentialUnknownException("No request")
        val callingRequest = request.callingRequest as? CreatePublicKeyCredentialRequest
            ?: throw CreateCredentialUnknownException("Not a passkey request")
        verifier.verifiedOrigin(request.callingAppInfo)
            ?: throw CreateCredentialUnknownException("Caller not allowed")
        val clientDataHash = callingRequest.clientDataHash
            ?: throw CreateCredentialUnknownException("No clientDataHash")
        val creation = try {
            RequestParser.parseCreation(callingRequest.requestJson)
        } catch (e: InvalidRequestException) {
            AppLog.w("Invalid creation request", e)
            throw CreateCredentialUnknownException("Invalid request")
        }
        val algorithm = SigningAlgorithm.choose(creation.offeredAlgorithms, KeystoreKeys.availableAlgorithms(this))
            ?: throw CreatePublicKeyCredentialDomException(NotSupportedError(), "No supported algorithm")
        val storedIds = dao.findByRpId(creation.rpId).map { it.credentialId }
        if (CredentialSelection.isExcluded(storedIds, creation.excludeCredentialIds)) {
            throw CreatePublicKeyCredentialDomException(InvalidStateError(), "Already registered")
        }
        if (BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            throw CreateCredentialUnknownException(getString(R.string.error_no_biometric))
        }

        val credentialId = ByteArray(CREDENTIAL_ID_LENGTH).also { SecureRandom().nextBytes(it) }
        val key = try {
            withContext(Dispatchers.IO) { KeystoreKeys.generate(KeystoreKeys.aliasFor(credentialId), algorithm) }
        } catch (e: KeyGenerationException) {
            AppLog.w("Key generation failed", e)
            throw CreateCredentialUnknownException(getString(R.string.error_key_generation))
        }
        val response = try {
            selfTest(key, clientDataHash, creation)
            registrationResponse(creation.rpId, credentialId, key)
        } catch (e: Throwable) {
            KeystoreKeys.delete(key.alias)
            throw e
        }
        // Cancellation must not come between the commit and the deletion of the keys that follows
        // from it: a CancellationException after the commit would otherwise delete the key of the
        // saved credential, whose predecessors are already gone from the database.
        withContext(NonCancellable) {
            val replacedAliases = try {
                save(credentialId, key, creation)
            } catch (e: Throwable) {
                KeystoreKeys.delete(key.alias)
                throw e
            }
            deleteReplacedKeys(replacedAliases)
        }
        return response
    }

    /** Deletes the keys of replaced credentials: failing to do so must not fail the new credential. */
    private suspend fun deleteReplacedKeys(aliases: List<String>) {
        withContext(Dispatchers.IO) {
            for (alias in aliases) {
                try {
                    KeystoreKeys.delete(alias)
                } catch (e: Exception) {
                    AppLog.w("Cannot delete a replaced key", e)
                }
            }
        }
    }

    /**
     * Signs with the new key once the user authenticates (design §5.1 step 4): this checks both that
     * the key works and that the user is verified.
     */
    private suspend fun selfTest(key: GeneratedKey, clientDataHash: ByteArray, creation: CreationRequest) {
        val data = SELF_TEST_PREFIX + clientDataHash
        val text = PromptText(
            title = getString(R.string.prompt_create_title, creation.rpId),
            subtitle = creation.userName.ifEmpty { null },
            negativeButton = getString(android.R.string.cancel),
        )
        val signature = try {
            signer.sign(KeystoreKeys.initSignature(key.alias, key.algorithm), data, text)
        } catch (e: BiometricCancelledException) {
            throw CreateCredentialCancellationException()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Self test failed", e)
            throw CreateCredentialUnknownException(getString(R.string.error_biometric))
        }
        val valid = Signature.getInstance(KeystoreKeys.signatureNameOf(key.algorithm)).run {
            initVerify(key.publicKey)
            update(data)
            verify(signature)
        }
        if (!valid) throw CreateCredentialUnknownException("Self test signature is invalid")
    }

    private fun registrationResponse(rpId: String, credentialId: ByteArray, key: GeneratedKey): String {
        val authenticatorData = AuthenticatorData.forRegistration(rpId, credentialId, CoseKey.encode(key.algorithm, key.publicKey))
        return ResponseJson.registration(
            credentialId = credentialId,
            attestationObject = AttestationObject.encodeNone(authenticatorData),
            authenticatorData = authenticatorData,
            algorithm = key.algorithm,
            publicKeySpki = key.publicKey.encoded,
        )
    }

    /**
     * Saves the credential in place of older ones of the same user (F-C4), and returns the Keystore
     * aliases of those, for the caller to delete.
     */
    private suspend fun save(credentialId: ByteArray, key: GeneratedKey, creation: CreationRequest): List<String> {
        val now = System.currentTimeMillis()
        val credential = CredentialEntity(
            credentialId = credentialId,
            keystoreAlias = key.alias,
            rpId = creation.rpId,
            userHandle = creation.userHandle,
            userName = creation.userName,
            userDisplayName = creation.userDisplayName,
            signCount = 0,
            createdAt = now,
            lastUsedAt = now,
            securityLevel = key.securityLevel,
            invalidated = false,
            algorithm = key.algorithm.coseId,
        )
        return try {
            dao.insertReplacingUser(credential)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Cannot save the credential", e)
            throw CreateCredentialUnknownException("Cannot save the credential")
        }
    }

    private companion object {
        const val CREDENTIAL_ID_LENGTH = 32
        val SELF_TEST_PREFIX = "selftest".toByteArray(Charsets.US_ASCII)
    }
}
