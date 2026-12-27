package jp.nya3.fudokey.data

import androidx.room.testing.MigrationTestHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** A migration that loses a credential loses the account behind it: each one must keep them all. */
@RunWith(AndroidJUnit4::class)
class MigrationTest {
    @get:Rule
    val helper = MigrationTestHelper(InstrumentationRegistry.getInstrumentation(), CredentialDb::class.java)

    @Test
    fun version2KeepsTheCredentialsAsEs256() {
        helper.createDatabase(NAME, 1).use { db ->
            db.execSQL(
                "INSERT INTO credentials (credentialId, keystoreAlias, rpId, userHandle, userName, userDisplayName, " +
                    "signCount, createdAt, lastUsedAt, securityLevel, invalidated) " +
                    "VALUES (x'0102', 'pk_a', 'example.com', x'03', 'alice', 'Alice', 5, 10, 20, 2, 0)",
            )
        }

        helper.runMigrationsAndValidate(NAME, 2, true).use { db ->
            db.query("SELECT credentialId, keystoreAlias, signCount, algorithm FROM credentials").use { cursor ->
                assertEquals(1, cursor.count)
                assertTrue(cursor.moveToFirst())
                assertArrayEquals(byteArrayOf(1, 2), cursor.getBlob(0))
                assertEquals("pk_a", cursor.getString(1))
                assertEquals(5L, cursor.getLong(2))
                assertEquals(-7L, cursor.getLong(3))
            }
        }
    }

    private companion object {
        const val NAME = "migration-test.db"
    }
}
