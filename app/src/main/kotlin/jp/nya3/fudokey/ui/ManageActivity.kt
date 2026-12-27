package jp.nya3.fudokey.ui

import android.app.PendingIntent
import android.os.Bundle
import android.security.keystore.KeyProperties
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import jp.nya3.fudokey.AppLog
import jp.nya3.fudokey.R
import jp.nya3.fudokey.data.CredentialDb
import jp.nya3.fudokey.data.CredentialEntity
import jp.nya3.fudokey.security.BiometricCancelledException
import jp.nya3.fudokey.security.BiometricSigner
import jp.nya3.fudokey.security.KeystoreKeys
import jp.nya3.fudokey.security.PromptText
import jp.nya3.fudokey.webauthn.SigningAlgorithm
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The management screen (design §2.3): lists the credentials, deletes them, and leads to the system
 * settings that enable the provider. It is also the `settingsActivity` of the provider.
 */
class ManageActivity : FragmentActivity() {
    private val dao by lazy { CredentialDb.get(this).credentialDao() }
    private val signer by lazy { BiometricSigner(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        setContent {
            val credentials by dao.observeAll().collectAsStateWithLifecycle(initialValue = emptyList())
            FudoKeyTheme {
                ManageScreen(
                    credentials = credentials,
                    onOpenProviderSettings = ::openProviderSettings,
                    onDelete = ::delete,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        lifecycleScope.launch { markInvalidatedKeys() }
    }

    /**
     * Marks the credentials whose keys became unusable, as after a new biometric enrollment, so that
     * the list shows them without waiting for a failed sign-in (F-G4).
     */
    private suspend fun markInvalidatedKeys() {
        for (credential in dao.findValid()) {
            val usable = try {
                withContext(Dispatchers.IO) { KeystoreKeys.isUsable(credential.keystoreAlias, credential.signingAlgorithm) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // Not known to be invalidated, as when the Keystore is busy: checked again on the next resume.
                AppLog.w("Cannot check a key", e)
                true
            }
            if (!usable) dao.markInvalidated(credential.credentialId)
        }
    }

    private fun openProviderSettings() {
        try {
            CredentialManager.create(this).createSettingsPendingIntent().send()
        } catch (e: PendingIntent.CanceledException) {
            AppLog.w("Cannot open the provider settings", e)
        }
    }

    /** Deletes [credential] after biometric authentication: its row, then its key. */
    private fun delete(credential: CredentialEntity) {
        lifecycleScope.launch {
            val text = PromptText(
                title = getString(R.string.prompt_delete_title, credential.rpId),
                subtitle = credential.userName.ifEmpty { null },
                negativeButton = getString(android.R.string.cancel),
            )
            try {
                signer.confirmUser(text)
            } catch (e: BiometricCancelledException) {
                return@launch
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLog.w("Authentication failed", e)
                Toast.makeText(this@ManageActivity, R.string.error_biometric, Toast.LENGTH_LONG).show()
                return@launch
            }
            dao.delete(credential.credentialId)
            withContext(Dispatchers.IO) { KeystoreKeys.delete(credential.keystoreAlias) }
        }
    }
}

@Composable
private fun FudoKeyTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme(), content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ManageScreen(
    credentials: List<CredentialEntity>,
    onOpenProviderSettings: () -> Unit,
    onDelete: (CredentialEntity) -> Unit,
) {
    var pendingDeletion by remember { mutableStateOf<CredentialEntity?>(null) }
    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.app_name)) }) }) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Button(onClick = onOpenProviderSettings, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.open_provider_settings))
                }
            }
            if (credentials.isEmpty()) {
                item { Text(stringResource(R.string.no_credentials), style = MaterialTheme.typography.bodyLarge) }
            }
            items(credentials, key = { it.keystoreAlias }) { credential ->
                CredentialCard(credential, onDelete = { pendingDeletion = credential })
            }
        }
    }
    pendingDeletion?.let { credential ->
        AlertDialog(
            onDismissRequest = { pendingDeletion = null },
            title = { Text(stringResource(R.string.delete_title)) },
            text = { Text(stringResource(R.string.delete_message, credential.rpId, credential.userName)) },
            confirmButton = {
                TextButton(onClick = {
                    pendingDeletion = null
                    onDelete(credential)
                }) { Text(stringResource(R.string.delete)) }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeletion = null }) { Text(stringResource(android.R.string.cancel)) }
            },
        )
    }
}

@Composable
private fun CredentialCard(credential: CredentialEntity, onDelete: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(credential.rpId, style = MaterialTheme.typography.titleMedium)
            Text(credential.userName, style = MaterialTheme.typography.bodyMedium)
            if (credential.userDisplayName.isNotEmpty() && credential.userDisplayName != credential.userName) {
                Text(credential.userDisplayName, style = MaterialTheme.typography.bodyMedium)
            }
            Text(stringResource(R.string.created_at, formatTime(credential.createdAt)), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.last_used_at, formatTime(credential.lastUsedAt)), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.sign_count, credential.signCount), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(algorithmName(credential.signingAlgorithm)), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(securityLevelName(credential.securityLevel)), style = MaterialTheme.typography.bodySmall)
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (credential.invalidated) {
                    Text(
                        stringResource(R.string.invalidated),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.weight(1f),
                    )
                } else {
                    Text("", modifier = Modifier.weight(1f))
                }
                TextButton(onClick = onDelete) { Text(stringResource(R.string.delete)) }
            }
        }
    }
}

private val timeFormatter = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM)

private fun formatTime(epochMillis: Long): String =
    timeFormatter.format(Instant.ofEpochMilli(epochMillis).atZone(ZoneId.systemDefault()))

private fun algorithmName(algorithm: SigningAlgorithm): Int =
    when (algorithm) {
        SigningAlgorithm.ML_DSA_87 -> R.string.algorithm_ml_dsa_87
        SigningAlgorithm.ML_DSA_65 -> R.string.algorithm_ml_dsa_65
        SigningAlgorithm.ES384 -> R.string.algorithm_es384
        SigningAlgorithm.ES256 -> R.string.algorithm_es256
    }

private fun securityLevelName(securityLevel: Int): Int =
    when (securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> R.string.security_level_strongbox
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> R.string.security_level_tee
        else -> R.string.security_level_other
    }
