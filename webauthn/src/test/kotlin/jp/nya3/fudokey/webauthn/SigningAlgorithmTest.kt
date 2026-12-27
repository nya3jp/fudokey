package jp.nya3.fudokey.webauthn

import jp.nya3.fudokey.webauthn.SigningAlgorithm.ES256
import jp.nya3.fudokey.webauthn.SigningAlgorithm.ES384
import jp.nya3.fudokey.webauthn.SigningAlgorithm.ML_DSA_65
import jp.nya3.fudokey.webauthn.SigningAlgorithm.ML_DSA_87
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SigningAlgorithmTest {
    @Test
    fun choosesTheStrongestWhateverTheOrderOfTheRp() {
        val all = setOf(ES256, ES384, ML_DSA_65, ML_DSA_87)
        assertEquals(ML_DSA_87, SigningAlgorithm.choose(offered = all, available = all))
        assertEquals(ML_DSA_65, SigningAlgorithm.choose(offered = setOf(ES256, ES384, ML_DSA_65), available = all))
        assertEquals(ES384, SigningAlgorithm.choose(offered = setOf(ES256, ES384), available = all))
        assertEquals(ES256, SigningAlgorithm.choose(offered = setOf(ES256), available = all))
    }

    @Test
    fun skipsWhatTheDeviceLacks() {
        val withoutMlDsa = setOf(ES384, ES256)
        assertEquals(ES256, SigningAlgorithm.choose(offered = setOf(ML_DSA_65, ES256), available = withoutMlDsa))
        assertNull(SigningAlgorithm.choose(offered = setOf(ML_DSA_65), available = withoutMlDsa))
        assertNull(SigningAlgorithm.choose(offered = emptySet(), available = withoutMlDsa))
    }

    /** The identifiers are stored in the database, so they must never change. */
    @Test
    fun coseIdsAreFixed() {
        assertEquals(
            mapOf(ML_DSA_87 to -50L, ML_DSA_65 to -49L, ES384 to -35L, ES256 to -7L),
            SigningAlgorithm.entries.associateWith { it.coseId },
        )
        for (algorithm in SigningAlgorithm.entries) assertEquals(algorithm, SigningAlgorithm.fromCoseId(algorithm.coseId))
        assertNull(SigningAlgorithm.fromCoseId(-257))
    }
}
