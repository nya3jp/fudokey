package jp.nya3.fudokey.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import jp.nya3.fudokey.webauthn.CredentialAlgorithm

/** A passkey (design §4.1). It holds no secret: the private key stays in the Keystore under [keystoreAlias]. */
@Entity(
    tableName = "credentials",
    indices = [Index("rpId"), Index(value = ["rpId", "userHandle"], unique = true)],
)
class CredentialEntity(
    @PrimaryKey val credentialId: ByteArray,
    val keystoreAlias: String,
    val rpId: String,
    val userHandle: ByteArray,
    val userName: String,
    val userDisplayName: String,
    val signCount: Long,
    val createdAt: Long,
    val lastUsedAt: Long,
    /** The `KeyInfo.securityLevel` of the key: StrongBox or TEE. */
    val securityLevel: Int,
    /** Whether the key was found invalidated, as by a new biometric enrollment (F-G4). */
    val invalidated: Boolean,
    /** The algorithm of the key, stored as its COSE identifier. The credentials of version 1 are all ES256. */
    @ColumnInfo(defaultValue = "-7") val algorithm: CredentialAlgorithm,
)
