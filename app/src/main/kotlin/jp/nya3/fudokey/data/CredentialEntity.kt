package jp.nya3.fudokey.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import jp.nya3.fudokey.webauthn.SigningAlgorithm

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
    /** The COSE identifier of the signature algorithm. Version 1 of the database had only ES256 (-7). */
    @ColumnInfo(defaultValue = "-7") val algorithm: Long,
) {
    /** The algorithm of [algorithm], which is always one that this app created a key for. */
    val signingAlgorithm: SigningAlgorithm
        get() = checkNotNull(SigningAlgorithm.fromCoseId(algorithm)) { "Unknown algorithm" }
}
