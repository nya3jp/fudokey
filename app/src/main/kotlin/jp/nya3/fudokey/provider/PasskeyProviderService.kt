package jp.nya3.fudokey.provider

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.time.Instant
import jp.nya3.fudokey.AppLog
import jp.nya3.fudokey.R
import jp.nya3.fudokey.data.CredentialDb
import jp.nya3.fudokey.data.CredentialEntity
import jp.nya3.fudokey.security.CallerVerifier
import jp.nya3.fudokey.security.KeystoreKeys
import jp.nya3.fudokey.webauthn.Base64Url
import jp.nya3.fudokey.webauthn.CredentialSelection
import jp.nya3.fudokey.webauthn.InvalidRequestException
import jp.nya3.fudokey.webauthn.RequestParser
import jp.nya3.fudokey.webauthn.SigningAlgorithm
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * The begin phase of Credential Manager (design §5.1 step 1, §5.2 step 1): it only reads the
 * database, and offers entries whose selection starts [CreatePasskeyActivity] or
 * [GetPasskeyActivity]. Requests that cannot succeed get no entry, so that other providers serve
 * them undisturbed.
 */
class PasskeyProviderService : CredentialProviderService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val verifier by lazy { CallerVerifier.fromAssets(this) }
    private val dao by lazy { CredentialDb.get(this).credentialDao() }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    /** Calls [callback] unless [cancellationSignal] cancels the request first. */
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val job = scope.launch {
            val response = try {
                beginCreate(request)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLog.w("Begin create failed", e)
                callback.onError(CreateCredentialUnknownException())
                return@launch
            }
            callback.onResult(response)
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    /** Calls [callback] unless [cancellationSignal] cancels the request first. */
    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val job = scope.launch {
            val response = try {
                beginGet(request)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLog.w("Begin get failed", e)
                callback.onError(GetCredentialUnknownException())
                return@launch
            }
            callback.onResult(response)
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    /** Nothing to clear: the provider keeps no sign-in state. */
    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    private suspend fun beginCreate(request: BeginCreateCredentialRequest): BeginCreateCredentialResponse {
        val empty = BeginCreateCredentialResponse()
        if (request !is BeginCreatePublicKeyCredentialRequest) return empty
        verifier.verifiedOrigin(request.callingAppInfo) ?: return empty
        if (request.clientDataHash == null) return empty
        val creation = try {
            RequestParser.parseCreation(request.requestJson)
        } catch (e: InvalidRequestException) {
            AppLog.w("Invalid creation request", e)
            return empty
        }
        // CreatePasskeyActivity reports these errors if they still hold once the entry is selected.
        SigningAlgorithm.choose(creation.offeredAlgorithms, KeystoreKeys.availableAlgorithms(this)) ?: return empty
        val storedIds = dao.findByRpId(creation.rpId).map { it.credentialId }
        if (CredentialSelection.isExcluded(storedIds, creation.excludeCredentialIds)) return empty

        val intent = Intent(this, CreatePasskeyActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, REQUEST_CODE_CREATE, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val entry = CreateEntry.Builder(accountNameOf(creation.userName, creation.rpId), pendingIntent)
            .setDescription(getString(R.string.create_entry_description))
            .build()
        return BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build()
    }

    private suspend fun beginGet(request: BeginGetCredentialRequest): BeginGetCredentialResponse {
        val empty = BeginGetCredentialResponse()
        verifier.verifiedOrigin(request.callingAppInfo) ?: return empty
        val entries = mutableListOf<CredentialEntry>()
        for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
            if (option.clientDataHash == null) continue
            val assertion = try {
                RequestParser.parseAssertion(option.requestJson)
            } catch (e: InvalidRequestException) {
                AppLog.w("Invalid assertion request", e)
                continue
            }
            for (credential in dao.findByRpId(assertion.rpId)) {
                // An invalidated key cannot sign (F-G4); the management screen shows it as such.
                if (credential.invalidated) continue
                if (!CredentialSelection.isAllowed(credential.credentialId, assertion.allowCredentialIds)) continue
                entries += entryFor(credential, option)
            }
        }
        return BeginGetCredentialResponse.Builder().setCredentialEntries(entries).build()
    }

    private fun entryFor(credential: CredentialEntity, option: BeginGetPublicKeyCredentialOption): CredentialEntry {
        val intent = Intent(this, GetPasskeyActivity::class.java)
            .putExtra(GetPasskeyActivity.EXTRA_CREDENTIAL_ID, credential.credentialId)
            // Makes the PendingIntent of each credential distinct, as extras do not.
            .setIdentifier(Base64Url.encode(credential.credentialId))
        val pendingIntent = PendingIntent.getActivity(
            this, REQUEST_CODE_GET, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return PublicKeyCredentialEntry.Builder(
            this, accountNameOf(credential.userName, credential.rpId), pendingIntent, option,
        )
            .setDisplayName(credential.userDisplayName.ifEmpty { null })
            .setLastUsedTime(Instant.ofEpochMilli(credential.lastUsedAt))
            .build()
    }

    /** Entries need a non-empty account name: the user name, or the RP ID when the RP gave none. */
    private fun accountNameOf(userName: String, rpId: String): String = userName.ifEmpty { rpId }

    private companion object {
        const val REQUEST_CODE_CREATE = 1
        const val REQUEST_CODE_GET = 2
    }
}
