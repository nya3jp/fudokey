package jp.nya3.fudokey.data

import android.content.Context
import androidx.room.AutoMigration
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters

/**
 * The database of credentials. It holds no secret, so it is not encrypted, but it is excluded from
 * backups and device transfers (S-7). Schema changes need migrations that keep every credential.
 */
@Database(
    entities = [CredentialEntity::class],
    version = 2,
    exportSchema = true,
    // 2: adds the algorithm, ES256 for the existing credentials.
    autoMigrations = [AutoMigration(from = 1, to = 2)],
)
@TypeConverters(Converters::class)
abstract class CredentialDb : RoomDatabase() {
    abstract fun credentialDao(): CredentialDao

    companion object {
        private const val NAME = "credentials.db"

        @Volatile
        private var instance: CredentialDb? = null

        fun get(context: Context): CredentialDb =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(context.applicationContext, CredentialDb::class.java, NAME)
                    .build()
                    .also { instance = it }
            }
    }
}
