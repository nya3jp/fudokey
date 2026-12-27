package jp.nya3.fudokey.webauthn

/**
 * The signature algorithms of credentials, the most preferred first: post-quantum, then P-384, then
 * P-256 (design F-C1).
 */
enum class SigningAlgorithm(
    /** The COSE algorithm identifier, also stored in the database. */
    val coseId: Long,
) {
    /** ML-DSA-87 of FIPS 204 (RFC 9964). */
    ML_DSA_87(-50),

    /** ML-DSA-65 of FIPS 204 (RFC 9964). */
    ML_DSA_65(-49),

    /** ECDSA with SHA-384, on P-384. */
    ES384(-35),

    /** ECDSA with SHA-256, on P-256. */
    ES256(-7),
    ;

    companion object {
        /** Returns the algorithm of [coseId], or null if it is not supported. */
        fun fromCoseId(coseId: Long): SigningAlgorithm? = entries.find { it.coseId == coseId }

        /**
         * Returns the most preferred algorithm that is both [offered] by the RP and [available] on
         * the device, or null if there is none. The order of the RP is not followed: most list ES256
         * first for compatibility, and accept any algorithm they list.
         */
        fun choose(offered: Set<SigningAlgorithm>, available: Set<SigningAlgorithm>): SigningAlgorithm? =
            entries.find { it in offered && it in available }
    }
}
