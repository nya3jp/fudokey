package jp.nya3.fudokey.security

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/** Tests [CallerVerifier] with the real signing info of this app, standing in for Chrome. */
@RunWith(AndroidJUnit4::class)
class CallerVerifierTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val packageName = context.packageName
    private val signingInfo: SigningInfo = context.packageManager
        .getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo!!
    private val fingerprint = MessageDigest.getInstance("SHA-256")
        .digest(signingInfo.signingCertificateHistory[0].toByteArray())
        .joinToString(":") { "%02X".format(it) }

    private fun allowlist(packageName: String, fingerprint: String) =
        """{"apps": [{"type": "android", "info": {"package_name": "$packageName",
            "signatures": [{"build": "release", "cert_fingerprint_sha256": "$fingerprint"}]}}]}"""

    private fun caller(packageName: String = this.packageName, origin: String? = ORIGIN) =
        CallingAppInfo.create(packageName, signingInfo, origin)

    @Test
    fun returnsTheOriginOfAnAllowlistedCaller() {
        assertEquals(ORIGIN, CallerVerifier(allowlist(packageName, fingerprint)).verifiedOrigin(caller()))
    }

    @Test
    fun rejectsAnAllowlistedCallerWithoutOrigin() {
        assertNull(CallerVerifier(allowlist(packageName, fingerprint)).verifiedOrigin(caller(origin = null)))
    }

    @Test
    fun rejectsACallerWithAnotherCertificate() {
        val otherFingerprint = List(32) { "00" }.joinToString(":")
        assertNull(CallerVerifier(allowlist(packageName, otherFingerprint)).verifiedOrigin(caller()))
    }

    @Test
    fun rejectsACallerNotOnTheAllowlist() {
        assertNull(CallerVerifier(allowlist("com.example.other", fingerprint)).verifiedOrigin(caller()))
    }

    @Test
    fun rejectsAMissingCaller() {
        assertNull(CallerVerifier(allowlist(packageName, fingerprint)).verifiedOrigin(null))
    }

    @Test
    fun bundledAllowlistRejectsACallerClaimingToBeChrome() {
        // The package name of Chrome, but signed with the key of this app.
        assertNull(CallerVerifier.fromAssets(context).verifiedOrigin(caller(packageName = "com.android.chrome")))
        assertNull(CallerVerifier.fromAssets(context).verifiedOrigin(caller()))
    }

    private companion object {
        const val ORIGIN = "https://example.com"
    }
}
