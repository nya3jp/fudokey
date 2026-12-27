package jp.nya3.fudokey.webauthn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RequestParserTest {
    private fun creationJson(
        rp: String = """{"id": "example.com", "name": "Example"}""",
        userId: String = "\"AQID\"",
        params: String = """[{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}]""",
        exclude: String = """[{"type": "public-key", "id": "BAUG"}, {"type": "other", "id": "!!"}]""",
    ) = """
        {
          "challenge": "AAAA",
          "rp": $rp,
          "user": {"id": $userId, "name": "alice", "displayName": "Alice"},
          "pubKeyCredParams": $params,
          "excludeCredentials": $exclude,
          "authenticatorSelection": {"residentKey": "required", "userVerification": "preferred"},
          "attestation": "direct",
          "extensions": {"credProps": true}
        }
    """

    @Test
    fun parsesCreation() {
        val request = RequestParser.parseCreation(creationJson())

        assertEquals("example.com", request.rpId)
        assertArrayEquals(byteArrayOf(1, 2, 3), request.userHandle)
        assertEquals("alice", request.userName)
        assertEquals("Alice", request.userDisplayName)
        assertEquals(setOf(SigningAlgorithm.ES256), request.offeredAlgorithms)
        // The descriptor of an unknown type is ignored, even with an invalid ID.
        assertEquals(1, request.excludeCredentialIds.size)
        assertArrayEquals(byteArrayOf(4, 5, 6), request.excludeCredentialIds[0])
    }

    @Test
    fun parsesOfferedAlgorithms() {
        fun offered(params: String) = RequestParser.parseCreation(creationJson(params = params)).offeredAlgorithms

        assertEquals(
            SigningAlgorithm.entries.toSet(),
            offered("""[-7, -35, -48, -49, -50, -257]""".replace(Regex("-\\d+")) { """{"type": "public-key", "alg": ${it.value}}""" }),
        )
        assertTrue(offered("""[{"type": "public-key", "alg": -257}]""").isEmpty())
        assertTrue(offered("""[{"type": "other", "alg": -7}]""").isEmpty())
        assertTrue(offered("[]").isEmpty())
    }

    @Test
    fun creationWithoutExcludeCredentialsHasNone() {
        val json = """{"rp": {"id": "a.example"}, "user": {"id": "AQ", "name": "n", "displayName": ""}, "pubKeyCredParams": []}"""
        assertTrue(RequestParser.parseCreation(json).excludeCredentialIds.isEmpty())
    }

    @Test
    fun rejectsMalformedCreation() {
        val invalid = listOf(
            "not json",
            creationJson(rp = """{"name": "No ID"}"""),
            creationJson(rp = """{"id": ""}"""),
            creationJson(userId = "\"\""),
            creationJson(userId = "\"" + Base64Url.encode(ByteArray(65)) + "\""),
            creationJson(userId = "\"not base64!\""),
            creationJson(exclude = """[{"type": "public-key", "id": "*"}]"""),
            creationJson(params = """[{"type": "public-key", "alg": "ES256"}]"""),
        )
        for (json in invalid) {
            assertThrows(json, InvalidRequestException::class.java) { RequestParser.parseCreation(json) }
        }
    }

    @Test
    fun rejectionDoesNotCarryTheRequest() {
        // The exception may be logged (S-8): neither it nor its causes may quote the request.
        val secret = "U2VjcmV0Q2hhbGxlbmdl"
        val invalid = listOf(
            """{"challenge": "$secret", "rp": {"id": 1}}""",
            """{"challenge": "$secret"} trailing""",
            creationJson(userId = "\"$secret!\""),
        )
        for (json in invalid) {
            val e = assertThrows(json, InvalidRequestException::class.java) { RequestParser.parseCreation(json) }
            for (thrown in generateSequence<Throwable>(e) { it.cause }) {
                assertFalse(json, thrown.toString().contains(secret))
            }
        }
    }

    @Test
    fun acceptsUserHandleOf64Bytes() {
        val userId = "\"" + Base64Url.encode(ByteArray(64) { 1 }) + "\""
        assertEquals(64, RequestParser.parseCreation(creationJson(userId = userId)).userHandle.size)
    }

    @Test
    fun parsesAssertion() {
        val json = """
            {"challenge": "AAAA", "rpId": "example.com", "userVerification": "discouraged",
             "allowCredentials": [{"type": "public-key", "id": "BAUG", "transports": ["internal"]}]}
        """
        val request = RequestParser.parseAssertion(json)

        assertEquals("example.com", request.rpId)
        assertEquals(1, request.allowCredentialIds.size)
        assertArrayEquals(byteArrayOf(4, 5, 6), request.allowCredentialIds[0])
    }

    @Test
    fun assertionWithoutAllowCredentialsAllowsAny() {
        assertTrue(RequestParser.parseAssertion("""{"challenge": "AAAA", "rpId": "example.com"}""").allowCredentialIds.isEmpty())
    }

    @Test
    fun rejectsMalformedAssertion() {
        val invalid = listOf(
            "[]",
            """{"challenge": "AAAA"}""",
            """{"rpId": ""}""",
            """{"rpId": "example.com", "allowCredentials": [{"type": "public-key"}]}""",
        )
        for (json in invalid) {
            assertThrows(json, InvalidRequestException::class.java) { RequestParser.parseAssertion(json) }
        }
    }
}
