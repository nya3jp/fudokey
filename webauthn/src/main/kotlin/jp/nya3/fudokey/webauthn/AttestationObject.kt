package jp.nya3.fudokey.webauthn

/** Builds attestation objects (WebAuthn §6.5, design §6.3). */
object AttestationObject {
    /** Returns the attestation object `{"fmt": "none", "attStmt": {}, "authData": authData}`. */
    fun encodeNone(authData: ByteArray): ByteArray =
        Cbor.encode(
            CborValue.Map(
                listOf(
                    CborValue.TextString("fmt") to CborValue.TextString("none"),
                    CborValue.TextString("attStmt") to CborValue.Map(emptyList()),
                    CborValue.TextString("authData") to CborValue.ByteString(authData),
                ),
            ),
        )
}
