package jp.nya3.fudokey.provider

import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import jp.nya3.fudokey.data.CredentialDb
import jp.nya3.fudokey.security.BiometricSigner
import jp.nya3.fudokey.security.CallerVerifier
import kotlinx.coroutines.launch

/**
 * The base of the activities of the selection phase: they have no UI of their own, only the
 * biometric prompt, and finish with the result of [handleRequest].
 */
abstract class ProviderActivity : FragmentActivity() {
    protected val verifier by lazy { CallerVerifier.fromAssets(this) }
    protected val dao by lazy { CredentialDb.get(this).credentialDao() }
    protected val signer by lazy { BiometricSigner(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (savedInstanceState != null) {
            // The process died during the request, which cannot resume: the prompt and its key
            // operation are gone.
            finishWithCancellation()
            return
        }
        lifecycleScope.launch {
            handleRequest()
            finish()
        }
    }

    /** Handles the request of the intent, and sets the result of the activity: always, even on failure. */
    protected abstract suspend fun handleRequest()

    /** Sets the result of a request that the user abandoned, and finishes. */
    protected abstract fun finishWithCancellation()
}
