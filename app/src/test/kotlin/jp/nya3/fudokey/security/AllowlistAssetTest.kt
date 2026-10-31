package jp.nya3.fudokey.security

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test

/** Guards the content of the bundled allowlist (S-2): Chrome stable, with its release key only. */
class AllowlistAssetTest {
    @Test
    fun allowsOnlyChromeStableSignedWithItsReleaseKey() {
        val json = File("src/main/assets/privileged_allowlist.json").readText()
        val packages = Regex("\"package_name\"\\s*:\\s*\"([^\"]+)\"").findAll(json).map { it.groupValues[1] }.toList()
        val fingerprints = Regex("\"cert_fingerprint_sha256\"\\s*:\\s*\"([^\"]+)\"").findAll(json).map { it.groupValues[1] }.toList()
        val builds = Regex("\"build\"\\s*:\\s*\"([^\"]+)\"").findAll(json).map { it.groupValues[1] }.toList()

        assertEquals(listOf("com.android.chrome"), packages)
        assertEquals(
            listOf("F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"),
            fingerprints,
        )
        assertEquals(listOf("release"), builds)
    }
}
