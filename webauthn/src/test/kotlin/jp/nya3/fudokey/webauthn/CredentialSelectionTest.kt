package jp.nya3.fudokey.webauthn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CredentialSelectionTest {
    private val a = byteArrayOf(1)
    private val b = byteArrayOf(2)

    @Test
    fun excludesWhenAStoredIdIsListed() {
        assertTrue(CredentialSelection.isExcluded(listOf(a, b), listOf(byteArrayOf(2))))
        assertFalse(CredentialSelection.isExcluded(listOf(a), listOf(b)))
        assertFalse(CredentialSelection.isExcluded(listOf(a), emptyList()))
        assertFalse(CredentialSelection.isExcluded(emptyList(), listOf(a)))
    }

    @Test
    fun allowsListedIdsOrAnyWhenTheListIsEmpty() {
        assertTrue(CredentialSelection.isAllowed(a, emptyList()))
        assertTrue(CredentialSelection.isAllowed(a, listOf(b, byteArrayOf(1))))
        assertFalse(CredentialSelection.isAllowed(a, listOf(b)))
    }
}
