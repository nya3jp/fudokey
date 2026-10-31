package jp.nya3.fudokey.webauthn

/** Matches stored credentials against the credential lists of requests. */
object CredentialSelection {
    /** Whether `excludeCredentials` names one of [storedIds], the credentials of the same RP (F-C2). */
    fun isExcluded(storedIds: List<ByteArray>, excludeIds: List<ByteArray>): Boolean =
        storedIds.any { stored -> excludeIds.any { it.contentEquals(stored) } }

    /** Whether `allowCredentials` allows [credentialId]: an empty list allows any (F-G1). */
    fun isAllowed(credentialId: ByteArray, allowIds: List<ByteArray>): Boolean =
        allowIds.isEmpty() || allowIds.any { it.contentEquals(credentialId) }
}
