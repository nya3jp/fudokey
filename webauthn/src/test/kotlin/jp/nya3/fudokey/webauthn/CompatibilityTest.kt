package jp.nya3.fudokey.webauthn

import com.webauthn4j.WebAuthnManager
import com.webauthn4j.credential.CredentialRecordImpl
import com.webauthn4j.data.AuthenticationParameters
import com.webauthn4j.data.PublicKeyCredentialParameters
import com.webauthn4j.data.PublicKeyCredentialType
import com.webauthn4j.data.RegistrationData
import com.webauthn4j.data.RegistrationParameters
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement
import com.webauthn4j.data.client.Origin
import com.webauthn4j.data.client.challenge.DefaultChallenge
import com.webauthn4j.server.ServerProperty
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

/**
 * Verifies the responses with webauthn4j as a relying party does (design §8.1). The test plays the
 * part of Chrome, which hashes its own clientDataJSON and puts it in place of the placeholder, and
 * of the Keystore, with a software key that only this test creates.
 */
@RunWith(Parameterized::class)
class CompatibilityTest(private val algorithm: SigningAlgorithm) {
    private val rpId = "example.com"
    private val origin = "https://example.com"
    private val manager = WebAuthnManager.createNonStrictWebAuthnManager()
    private val keyPair: KeyPair = when (algorithm) {
        SigningAlgorithm.ML_DSA_87 -> KeyPairGenerator.getInstance("ML-DSA-87")
        SigningAlgorithm.ML_DSA_65 -> KeyPairGenerator.getInstance("ML-DSA-65")
        SigningAlgorithm.ES384 -> KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }
        SigningAlgorithm.ES256 -> KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    }.generateKeyPair()
    private val credentialId = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val userHandle = byteArrayOf(1, 2, 3, 4)

    @Test
    fun registrationIsAccepted() {
        val registration = register(challenge = byteArrayOf(9, 9, 9))

        val attestedCredentialData = registration.attestationObject!!.authenticatorData.attestedCredentialData!!
        assertArrayEquals(credentialId, attestedCredentialData.credentialId)
        assertEquals(AuthenticatorData.AAGUID.toString(), attestedCredentialData.aaguid.toString())
        assertTrue(registration.attestationObject!!.attestationStatement is NoneAttestationStatement)
        val authenticatorData = registration.attestationObject!!.authenticatorData
        assertTrue(authenticatorData.isFlagUP)
        assertTrue(authenticatorData.isFlagUV)
        assertFalse(authenticatorData.isFlagBE)
        assertFalse(authenticatorData.isFlagBS)
        assertEquals(0L, authenticatorData.signCount)
        assertTrue(registration.clientExtensions!!.credProps!!.rk!!)
    }

    @Test
    fun assertionIsAccepted() {
        val registration = register(challenge = byteArrayOf(1))
        val record = CredentialRecordImpl(
            registration.attestationObject!!, registration.collectedClientData!!, registration.clientExtensions, registration.transports,
        )
        val challenge = byteArrayOf(5, 6, 7)

        val authentication = manager.verifyAuthenticationResponseJSON(
            assertionJson(challenge, signCount = 1),
            AuthenticationParameters(serverProperty(challenge), record, listOf(credentialId), true, true),
        )

        assertEquals(1L, authentication.authenticatorData!!.signCount)
        assertTrue(authentication.authenticatorData!!.isFlagUV)
        assertFalse(authentication.authenticatorData!!.isFlagBE)
        assertArrayEquals(userHandle, authentication.userHandle)
    }

    @Test
    fun assertionSignedOverOtherClientDataIsRejected() {
        val registration = register(challenge = byteArrayOf(1))
        val record = CredentialRecordImpl(
            registration.attestationObject!!, registration.collectedClientData!!, registration.clientExtensions, registration.transports,
        )
        val json = assertionJson(byteArrayOf(5), signCount = 1)
            // The client data of another challenge, which the signature does not cover.
            .replace(Base64Url.encode(clientDataJson("webauthn.get", byteArrayOf(5))), Base64Url.encode(clientDataJson("webauthn.get", byteArrayOf(6))))

        assertThrows(Exception::class.java) {
            manager.verifyAuthenticationResponseJSON(
                json, AuthenticationParameters(serverProperty(byteArrayOf(6)), record, listOf(credentialId), true, true),
            )
        }
    }

    @Test
    fun responsesUsePlaceholderClientData() {
        val json = Json.parseToJsonElement(registrationJson()).jsonObject
        val response = json["response"]!!.jsonObject
        assertEquals(ResponseJson.CLIENT_DATA_JSON_PLACEHOLDER, response["clientDataJSON"]!!.jsonPrimitive.content)
        assertEquals("{}", String(Base64Url.decode(ResponseJson.CLIENT_DATA_JSON_PLACEHOLDER)))
        assertEquals(JsonPrimitive(algorithm.coseId), response["publicKeyAlgorithm"])
        assertTrue(json["clientExtensionResults"]!!.jsonObject["credProps"]!!.jsonObject["rk"]!!.jsonPrimitive.boolean)
        assertArrayEquals(keyPair.public.encoded, Base64Url.decode(response["publicKey"]!!.jsonPrimitive.content))
        val assertion = Json.parseToJsonElement(
            ResponseJson.assertion(credentialId, ByteArray(37), ByteArray(70), userHandle),
        ).jsonObject
        assertEquals(JsonObject(emptyMap()), assertion["clientExtensionResults"])
    }

    private fun register(challenge: ByteArray): RegistrationData {
        val clientData = clientDataJson("webauthn.create", challenge)
        val json = registrationJson().replace(ResponseJson.CLIENT_DATA_JSON_PLACEHOLDER.quoted(), Base64Url.encode(clientData).quoted())
        return manager.verifyRegistrationResponseJSON(
            json,
            RegistrationParameters(
                serverProperty(challenge),
                listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.create(algorithm.coseId))),
                true,
                true,
            ),
        )
    }

    private fun registrationJson(): String {
        val authenticatorData = AuthenticatorData.forRegistration(
            rpId, credentialId, CoseKey.encode(algorithm, keyPair.public),
        )
        return ResponseJson.registration(
            credentialId, AttestationObject.encodeNone(authenticatorData), authenticatorData, algorithm, keyPair.public.encoded,
        )
    }

    private fun assertionJson(challenge: ByteArray, signCount: Long): String {
        val clientData = clientDataJson("webauthn.get", challenge)
        val clientDataHash = MessageDigest.getInstance("SHA-256").digest(clientData)
        val authenticatorData = AuthenticatorData.forAssertion(rpId, signCount)
        val signatureName = when (algorithm) {
            SigningAlgorithm.ML_DSA_87 -> "ML-DSA-87"
            SigningAlgorithm.ML_DSA_65 -> "ML-DSA-65"
            SigningAlgorithm.ES384 -> "SHA384withECDSA"
            SigningAlgorithm.ES256 -> "SHA256withECDSA"
        }
        val signature = Signature.getInstance(signatureName).run {
            initSign(keyPair.private)
            update(authenticatorData + clientDataHash)
            sign()
        }
        return ResponseJson.assertion(credentialId, authenticatorData, signature, userHandle)
            .replace(ResponseJson.CLIENT_DATA_JSON_PLACEHOLDER.quoted(), Base64Url.encode(clientData).quoted())
    }

    private fun clientDataJson(type: String, challenge: ByteArray): ByteArray =
        """{"type":"$type","challenge":"${Base64Url.encode(challenge)}","origin":"$origin","crossOrigin":false}"""
            .toByteArray()

    private fun serverProperty(challenge: ByteArray) =
        ServerProperty.builder().origin(Origin(origin)).rpId(rpId).challenge(DefaultChallenge(challenge)).build()

    private fun String.quoted() = "\"$this\""

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun algorithms() = SigningAlgorithm.entries

        init {
            // webauthn4j verifies ML-DSA with the installed providers. The JDK has it only since version 24.
            Security.addProvider(BouncyCastleProvider())
        }
    }
}
