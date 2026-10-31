package jp.nya3.fudokey.security

import android.content.Context
import androidx.credentials.provider.CallingAppInfo

/**
 * Verifies that a request comes from a privileged caller on the bundled allowlist (S-1, S-2): Chrome
 * stable. This is the only place that obtains the origin of a request.
 */
class CallerVerifier(private val allowlistJson: String) {
    /**
     * Returns the web origin that the privileged caller set, or null when the request must be
     * rejected: the caller is not on the allowlist, did not set an origin, or [callingAppInfo] is null.
     */
    fun verifiedOrigin(callingAppInfo: CallingAppInfo?): String? {
        if (callingAppInfo == null) return null
        return try {
            callingAppInfo.getOrigin(allowlistJson)
        } catch (e: IllegalStateException) {
            // Thrown when the caller set an origin but is not on the allowlist.
            null
        }
        // IllegalArgumentException, for a malformed allowlist, is a bug in the bundled asset: it crashes.
    }

    companion object {
        private const val ALLOWLIST_ASSET = "privileged_allowlist.json"

        fun fromAssets(context: Context): CallerVerifier =
            CallerVerifier(context.assets.open(ALLOWLIST_ASSET).use { it.readBytes().toString(Charsets.UTF_8) })
    }
}
