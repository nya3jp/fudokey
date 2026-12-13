package jp.nya3.fudokey.webauthn

/**
 * The algorithms of the credentials that the authenticator creates (F-C1, design §6.2), declared in
 * the order of preference: ES384 whenever the request offers it, otherwise ES256.
 */
enum class CredentialAlgorithm(
    /** The COSE algorithm identifier. */
    val coseAlgorithm: Long,
    /** The COSE identifier of the curve. */
    internal val coseCurve: Long,
    /** The size of the curve in bits. */
    val curveBits: Int,
    /** The standard name of the curve, for `ECGenParameterSpec`. */
    val curveName: String,
    /** The JCA name of the signature algorithm, whose ASN.1 DER output is the format of WebAuthn (design §6.4). */
    val signatureAlgorithm: String,
) {
    /** ECDSA on P-384 with SHA-384. */
    ES384(-35, 2, 384, "secp384r1", "SHA384withECDSA"),

    /** ECDSA on P-256 with SHA-256. */
    ES256(-7, 1, 256, "secp256r1", "SHA256withECDSA"),
    ;

    /** The size of each coordinate of a public key in bytes. */
    val coordinateSize: Int get() = (curveBits + 7) / 8

    companion object {
        /** Returns the algorithm of [coseAlgorithm], or null if it is not one of these. */
        fun fromCoseAlgorithm(coseAlgorithm: Long): CredentialAlgorithm? =
            entries.firstOrNull { it.coseAlgorithm == coseAlgorithm }
    }
}
