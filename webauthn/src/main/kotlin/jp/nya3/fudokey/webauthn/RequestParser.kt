package jp.nya3.fudokey.webauthn

import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

/**
 * Thrown when a request JSON is malformed or lacks a field that the authenticator needs. It carries
 * no cause, since the errors of the decoders quote the request, which may be logged (S-8).
 */
class InvalidRequestException(message: String) : Exception(message)

/** The fields of `PublicKeyCredentialCreationOptionsJSON` that the authenticator uses. */
class CreationRequest(
    val rpId: String,
    val userHandle: ByteArray,
    val userName: String,
    val userDisplayName: String,
    /**
     * The algorithm of the new credential: the most preferred of [CredentialAlgorithm] that
     * `pubKeyCredParams` offers, whatever its order there, or null if it offers none (F-C1).
     */
    val algorithm: CredentialAlgorithm?,
    val excludeCredentialIds: List<ByteArray>,
)

/** The fields of `PublicKeyCredentialRequestOptionsJSON` that the authenticator uses. */
class AssertionRequest(
    val rpId: String,
    /** The IDs of `allowCredentials`; empty when any discoverable credential is allowed. */
    val allowCredentialIds: List<ByteArray>,
)

/** Parses the request JSON that Credential Manager passes to providers (WebAuthn §5.1.10). */
object RequestParser {
    private const val MAX_USER_HANDLE_LENGTH = 64
    private const val TYPE_PUBLIC_KEY = "public-key"

    private val json = Json { ignoreUnknownKeys = true }

    /** Parses [requestJson]. Throws [InvalidRequestException] if it is malformed. */
    fun parseCreation(requestJson: String): CreationRequest {
        val options = decode<CreationOptionsJson>(requestJson)
        val rpId = options.rp.id ?: throw InvalidRequestException("Missing rp.id")
        requireValid(rpId.isNotEmpty()) { "Empty rp.id" }
        val userHandle = decodeBase64Url(options.user.id, "user.id")
        requireValid(userHandle.size in 1..MAX_USER_HANDLE_LENGTH) { "Invalid user.id length" }
        return CreationRequest(
            rpId = rpId,
            userHandle = userHandle,
            userName = options.user.name,
            userDisplayName = options.user.displayName,
            algorithm = selectAlgorithm(options.pubKeyCredParams),
            excludeCredentialIds = decodeDescriptors(options.excludeCredentials, "excludeCredentials"),
        )
    }

    /** Parses [requestJson]. Throws [InvalidRequestException] if it is malformed. */
    fun parseAssertion(requestJson: String): AssertionRequest {
        val options = decode<RequestOptionsJson>(requestJson)
        val rpId = options.rpId ?: throw InvalidRequestException("Missing rpId")
        requireValid(rpId.isNotEmpty()) { "Empty rpId" }
        return AssertionRequest(
            rpId = rpId,
            allowCredentialIds = decodeDescriptors(options.allowCredentials, "allowCredentials"),
        )
    }

    private fun selectAlgorithm(params: List<CredParamJson>): CredentialAlgorithm? {
        val offered = params.filter { it.type == TYPE_PUBLIC_KEY }.map { it.alg }.toSet()
        return CredentialAlgorithm.entries.firstOrNull { it.coseAlgorithm in offered }
    }

    private inline fun <reified T> decode(requestJson: String): T =
        try {
            json.decodeFromString<T>(requestJson)
        } catch (e: SerializationException) {
            throw InvalidRequestException("Malformed request JSON")
        } catch (e: IllegalArgumentException) {
            throw InvalidRequestException("Malformed request JSON")
        }

    /** Returns the IDs of the descriptors of type "public-key"; others are ignored as WebAuthn says. */
    private fun decodeDescriptors(descriptors: List<DescriptorJson>, field: String): List<ByteArray> =
        descriptors.filter { it.type == TYPE_PUBLIC_KEY }.map { decodeBase64Url(it.id, "$field.id") }

    private fun decodeBase64Url(text: String, field: String): ByteArray =
        try {
            Base64Url.decode(text)
        } catch (e: IllegalArgumentException) {
            throw InvalidRequestException("Invalid base64url in $field")
        }

    private inline fun requireValid(condition: Boolean, message: () -> String) {
        if (!condition) throw InvalidRequestException(message())
    }

    @Serializable
    private class CreationOptionsJson(
        val rp: RpJson,
        val user: UserJson,
        val pubKeyCredParams: List<CredParamJson>,
        val excludeCredentials: List<DescriptorJson> = emptyList(),
    )

    @Serializable
    private class RpJson(val id: String? = null)

    @Serializable
    private class UserJson(
        val id: String,
        val name: String = "",
        val displayName: String = "",
    )

    @Serializable
    private class CredParamJson(
        val type: String,
        val alg: Long,
    )

    @Serializable
    private class RequestOptionsJson(
        val rpId: String? = null,
        val allowCredentials: List<DescriptorJson> = emptyList(),
    )

    @Serializable
    private class DescriptorJson(
        val type: String,
        val id: String,
    )
}
