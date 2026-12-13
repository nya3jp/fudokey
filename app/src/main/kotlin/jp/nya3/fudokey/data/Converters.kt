package jp.nya3.fudokey.data

import androidx.room.TypeConverter
import jp.nya3.fudokey.webauthn.CredentialAlgorithm

/** Stores the algorithms of credentials as their COSE identifiers, which never change. */
class Converters {
    @TypeConverter
    fun fromAlgorithm(algorithm: CredentialAlgorithm): Long = algorithm.coseAlgorithm

    @TypeConverter
    fun toAlgorithm(coseAlgorithm: Long): CredentialAlgorithm =
        requireNotNull(CredentialAlgorithm.fromCoseAlgorithm(coseAlgorithm)) { "Unknown algorithm $coseAlgorithm" }
}
