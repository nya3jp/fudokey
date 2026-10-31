package jp.nya3.fudokey.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
abstract class CredentialDao {
    /** Returns the credentials of [rpId], the most recently used first. */
    @Query("SELECT * FROM credentials WHERE rpId = :rpId ORDER BY lastUsedAt DESC, credentialId")
    abstract suspend fun findByRpId(rpId: String): List<CredentialEntity>

    @Query("SELECT * FROM credentials WHERE credentialId = :credentialId")
    abstract suspend fun findById(credentialId: ByteArray): CredentialEntity?

    @Query("SELECT * FROM credentials ORDER BY rpId, userName, credentialId")
    abstract fun observeAll(): Flow<List<CredentialEntity>>

    @Query("SELECT * FROM credentials WHERE invalidated = 0")
    abstract suspend fun findValid(): List<CredentialEntity>

    /**
     * Inserts [credential] in place of the credentials of the same user of the same RP (F-C4), in one
     * transaction. Returns the Keystore aliases of the replaced credentials, for the caller to delete
     * once this commits.
     */
    @Transaction
    open suspend fun insertReplacingUser(credential: CredentialEntity): List<String> {
        val replaced = findByUser(credential.rpId, credential.userHandle)
        deleteByUser(credential.rpId, credential.userHandle)
        insert(credential)
        return replaced.map { it.keystoreAlias }
    }

    /**
     * Sets the sign count of the credential to [newCount] if it is still [oldCount], so that two
     * concurrent assertions cannot report the same count. Returns the number of updated rows: 0 or 1.
     */
    @Query(
        "UPDATE credentials SET signCount = :newCount, lastUsedAt = :usedAt " +
            "WHERE credentialId = :credentialId AND signCount = :oldCount",
    )
    abstract suspend fun updateSignCount(credentialId: ByteArray, oldCount: Long, newCount: Long, usedAt: Long): Int

    @Query("UPDATE credentials SET invalidated = 1 WHERE credentialId = :credentialId")
    abstract suspend fun markInvalidated(credentialId: ByteArray)

    @Query("DELETE FROM credentials WHERE credentialId = :credentialId")
    abstract suspend fun delete(credentialId: ByteArray): Int

    @Query("SELECT * FROM credentials WHERE rpId = :rpId AND userHandle = :userHandle")
    protected abstract suspend fun findByUser(rpId: String, userHandle: ByteArray): List<CredentialEntity>

    @Query("DELETE FROM credentials WHERE rpId = :rpId AND userHandle = :userHandle")
    protected abstract suspend fun deleteByUser(rpId: String, userHandle: ByteArray)

    @Insert
    protected abstract suspend fun insert(credential: CredentialEntity)
}
