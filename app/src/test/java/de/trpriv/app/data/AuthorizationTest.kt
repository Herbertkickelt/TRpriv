package de.trpriv.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class AuthorizationTest {

    private val today: LocalDate = LocalDate.of(2026, 12, 29)

    @Test
    fun `Standard-Freigabe ist gesperrt und kein Dev-Test`() {
        val auth = Authorization()
        assertFalse(auth.isActive(today))
        assertFalse(auth.isDevTest())
    }

    @Test
    fun `Nur Name oder nur Referenz reicht nicht`() {
        assertFalse(Authorization(authorizedBy = "Auditor").isActive(today))
        assertFalse(Authorization(authorizationRef = "REF-1").isActive(today))
        assertTrue(Authorization(authorizedBy = "Auditor", authorizationRef = "REF-1").isActive(today))
    }

    @Test
    fun `Dev-Test-Freigabe ist ab heute 30 Tage gültig und markiert`() {
        val auth = Authorization.devTest(today)
        assertTrue(auth.isActive(today))
        assertTrue(auth.isActive(today.plusDays(30)))
        assertFalse(auth.isActive(today.plusDays(31)))
        assertFalse(auth.isActive(today.minusDays(1)))
        assertTrue(auth.isDevTest())
        assertEquals(Authorization.DEV_REF, auth.authorizationRef)
        assertEquals(today.toString(), auth.validFrom)
        assertEquals(today.plusDays(30).toString(), auth.validUntil)
        assertTrue(auth.rulesOfEngagement.isNotEmpty())
    }

    @Test
    fun `Echte Freigabe wird nicht als Dev-Test erkannt`() {
        val auth = Authorization(authorizedBy = "Auditor", authorizationRef = "KUNDE-2026-001")
        assertTrue(auth.isActive(today))
        assertFalse(auth.isDevTest())
    }
}
