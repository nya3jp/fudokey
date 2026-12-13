package jp.nya3.fudokey.data

import androidx.room.Room
import androidx.room.testing.MigrationTestHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import jp.nya3.fudokey.webauthn.CredentialAlgorithm
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CredentialDbMigrationTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    @get:Rule
    val helper = MigrationTestHelper(instrumentation, CredentialDb::class.java)

    @After
    fun deleteDb() {
        instrumentation.targetContext.deleteDatabase(NAME)
    }

    @Test
    fun migration1To2KeepsTheCredentialsAsEs256() = runBlocking {
        helper.createDatabase(NAME, 1).use { db ->
            db.execSQL(
                "INSERT INTO credentials (credentialId, keystoreAlias, rpId, userHandle, userName, userDisplayName, " +
                    "signCount, createdAt, lastUsedAt, securityLevel, invalidated) " +
                    "VALUES (x'0102', 'pk_AQI', 'example.com', x'03', 'alice', 'Alice', 5, 1, 2, 2, 0)",
            )
        }
        helper.runMigrationsAndValidate(NAME, 2, true).close()

        val db = Room.databaseBuilder(instrumentation.targetContext, CredentialDb::class.java, NAME).build()
        try {
            val credential = db.credentialDao().findById(byteArrayOf(1, 2))!!
            assertEquals(CredentialAlgorithm.ES256, credential.algorithm)
            assertEquals("pk_AQI", credential.keystoreAlias)
            assertEquals(5L, credential.signCount)
        } finally {
            db.close()
        }
    }

    private companion object {
        const val NAME = "migration-test.db"
    }
}
