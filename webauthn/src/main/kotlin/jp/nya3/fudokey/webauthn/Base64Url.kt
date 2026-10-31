package jp.nya3.fudokey.webauthn

import java.util.Base64

/** Base64url without padding, the encoding of binary values in WebAuthn JSON. */
object Base64Url {
    fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Decodes [text], with or without padding. Throws [IllegalArgumentException] if it is not base64url. */
    fun decode(text: String): ByteArray = Base64.getUrlDecoder().decode(text)
}
