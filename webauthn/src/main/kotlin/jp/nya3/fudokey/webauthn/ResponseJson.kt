package jp.nya3.fudokey.webauthn

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/** Builds the response JSON that providers return to Credential Manager (WebAuthn §5.1, design §6.5). */
object ResponseJson {
    /**
     * The clientDataJSON of responses: base64url("{}"). Providers sign the clientDataHash of the
     * request, and the privileged caller (Chrome) replaces this with the clientDataJSON it hashed.
     */
    const val CLIENT_DATA_JSON_PLACEHOLDER = "e30"

    /**
     * Returns `RegistrationResponseJSON`, with [publicKeySpki] the DER SubjectPublicKeyInfo of a key
     * of [algorithm].
     */
    fun registration(
        credentialId: ByteArray,
        attestationObject: ByteArray,
        authenticatorData: ByteArray,
        publicKeySpki: ByteArray,
        algorithm: CredentialAlgorithm,
    ): String {
        val id = Base64Url.encode(credentialId)
        return buildJsonObject {
            put("id", id)
            put("rawId", id)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", CLIENT_DATA_JSON_PLACEHOLDER)
                put("attestationObject", Base64Url.encode(attestationObject))
                put("authenticatorData", Base64Url.encode(authenticatorData))
                put("publicKey", Base64Url.encode(publicKeySpki))
                put("publicKeyAlgorithm", algorithm.coseAlgorithm)
                put("transports", buildJsonArray { add(JsonPrimitive("internal")) })
            }
            putJsonObject("clientExtensionResults") {
                putJsonObject("credProps") { put("rk", true) }
            }
        }.toString()
    }

    /** Returns `AuthenticationResponseJSON`, with [signature] the DER ECDSA signature. */
    fun assertion(
        credentialId: ByteArray,
        authenticatorData: ByteArray,
        signature: ByteArray,
        userHandle: ByteArray,
    ): String {
        val id = Base64Url.encode(credentialId)
        return buildJsonObject {
            put("id", id)
            put("rawId", id)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", CLIENT_DATA_JSON_PLACEHOLDER)
                put("authenticatorData", Base64Url.encode(authenticatorData))
                put("signature", Base64Url.encode(signature))
                put("userHandle", Base64Url.encode(userHandle))
            }
            putJsonObject("clientExtensionResults") {}
        }.toString()
    }
}
