package jp.nya3.fudokey.data

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import jp.nya3.fudokey.webauthn.CredentialAlgorithm
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CredentialDaoTest {
    private val db = Room.inMemoryDatabaseBuilder(
        InstrumentationRegistry.getInstrumentation().targetContext, CredentialDb::class.java,
    ).build()
    private val dao = db.credentialDao()

    @After
    fun closeDb() {
        db.close()
    }

    private fun credential(id: Int, rpId: String = "example.com", user: Int = 1, lastUsedAt: Long = 0, signCount: Long = 0) =
        CredentialEntity(
            credentialId = byteArrayOf(id.toByte()),
            keystoreAlias = "pk_$id",
            rpId = rpId,
            userHandle = byteArrayOf(user.toByte()),
            userName = "user$user",
            userDisplayName = "",
            signCount = signCount,
            createdAt = 0,
            lastUsedAt = lastUsedAt,
            securityLevel = 1,
            invalidated = false,
            algorithm = CredentialAlgorithm.ES256,
        )

    @Test
    fun insertReplacesTheCredentialOfTheSameUserOfTheSameRp() = runBlocking {
        assertEquals(emptyList<String>(), dao.insertReplacingUser(credential(1)))
        assertEquals(emptyList<String>(), dao.insertReplacingUser(credential(2, user = 2)))
        assertEquals(emptyList<String>(), dao.insertReplacingUser(credential(3, rpId = "other.example")))

        assertEquals(listOf("pk_1"), dao.insertReplacingUser(credential(4)))

        assertNull(dao.findById(byteArrayOf(1)))
        assertEquals(listOf("pk_2", "pk_4"), dao.findByRpId("example.com").map { it.keystoreAlias }.sorted())
        assertEquals(listOf("pk_3"), dao.findByRpId("other.example").map { it.keystoreAlias })
    }

    @Test
    fun findByRpIdListsTheMostRecentlyUsedFirst() = runBlocking {
        dao.insertReplacingUser(credential(1, user = 1, lastUsedAt = 10))
        dao.insertReplacingUser(credential(2, user = 2, lastUsedAt = 30))
        dao.insertReplacingUser(credential(3, user = 3, lastUsedAt = 20))

        assertEquals(listOf("pk_2", "pk_3", "pk_1"), dao.findByRpId("example.com").map { it.keystoreAlias })
    }

    @Test
    fun updateSignCountSucceedsOnlyFromTheExpectedCount() = runBlocking {
        dao.insertReplacingUser(credential(1, signCount = 5))

        assertEquals(1, dao.updateSignCount(byteArrayOf(1), oldCount = 5, newCount = 6, usedAt = 100))
        // A concurrent assertion that read count 5 too must fail.
        assertEquals(0, dao.updateSignCount(byteArrayOf(1), oldCount = 5, newCount = 6, usedAt = 200))
        assertEquals(0, dao.updateSignCount(byteArrayOf(9), oldCount = 0, newCount = 1, usedAt = 200))

        val updated = dao.findById(byteArrayOf(1))!!
        assertEquals(6L, updated.signCount)
        assertEquals(100L, updated.lastUsedAt)
    }

    @Test
    fun markInvalidatedExcludesTheCredentialFromValidOnes() = runBlocking {
        dao.insertReplacingUser(credential(1, user = 1))
        dao.insertReplacingUser(credential(2, user = 2))

        dao.markInvalidated(byteArrayOf(1))

        assertTrue(dao.findById(byteArrayOf(1))!!.invalidated)
        assertEquals(listOf("pk_2"), dao.findValid().map { it.keystoreAlias })
    }

    @Test
    fun deleteRemovesTheRow() = runBlocking {
        dao.insertReplacingUser(credential(1))

        assertEquals(1, dao.delete(byteArrayOf(1)))
        assertEquals(0, dao.delete(byteArrayOf(1)))
        assertEquals(emptyList<CredentialEntity>(), dao.observeAll().first())
    }

    @Test
    fun keepsBinaryColumns() = runBlocking {
        val id = ByteArray(32) { (it * 7).toByte() }
        dao.insertReplacingUser(
            CredentialEntity(
                id, "pk_x", "example.com", byteArrayOf(0, -1, 2), "n", "d", 0, 1, 2, 2, false, CredentialAlgorithm.ES384,
            ),
        )
        val stored = dao.findById(id.copyOf())!!
        assertArrayEquals(id, stored.credentialId)
        assertArrayEquals(byteArrayOf(0, -1, 2), stored.userHandle)
        assertEquals(CredentialAlgorithm.ES384, stored.algorithm)
    }
}
