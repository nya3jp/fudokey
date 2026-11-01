package jp.nya3.fudokey

import android.util.Log

/**
 * The only logging of the app. Messages must be fixed text: never a challenge, clientDataHash, user
 * handle, credential ID or signature (S-8). Release builds log nothing.
 */
internal object AppLog {
    private const val TAG = "FudoKey"

    fun w(message: String, throwable: Throwable? = null) {
        if (BuildConfig.DEBUG) Log.w(TAG, message, throwable)
    }
}
