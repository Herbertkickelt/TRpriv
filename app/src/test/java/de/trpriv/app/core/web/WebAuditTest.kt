package de.trpriv.app.core.web

import de.trpriv.app.core.selftest.LocalTestServer
import de.trpriv.app.data.Severity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Web-Härte-Prüfungen gegen den lokalen Selbsttest-Server:
 * XSS-Reflexion (/?q=…, encoded /?e=…) sowie CORS-/Cookie-Audit
 * (/api/data, /api/open, /api/null).
 */
class WebAuditTest {

    private var port = 0

    @Before
    fun setUp() {
        port = LocalTestServer.start()
    }

    @After
    fun tearDown() {
        LocalTestServer.stop()
    }

    @Test
    fun xssTesterDetectsReflectedQParamAsTextContext() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = XssReflectionTester().test(
            "http://127.0.0.1:$port/?q=suche", emptyMap()
        ) { logs.add(it) }

        assertEquals("Genau eine Reflektion erwartet: $findings", 1, findings.size)
        val f = findings.first()
        assertEquals("q", f.param)
        assertEquals("Text-Kontext → MEDIUM", Severity.MEDIUM, f.severity)
        assertTrue("Text-Kontext erwartet: ${f.context}", f.context.startsWith("Text-Kontext"))
        assertTrue("Evidence soll die Fundstelle enthalten: ${f.evidence}", f.evidence.contains("Suche:"))
        assertTrue(logs.any { it.contains("Reflexion erkannt") })
    }

    @Test
    fun xssTesterFindsNoReflectionForUnreflectedParam() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = XssReflectionTester().test(
            "http://127.0.0.1:$port/nix?x=1", emptyMap()
        ) { logs.add(it) }

        assertTrue("Kein Finding erwartet: $findings", findings.isEmpty())
        assertTrue(logs.any { it.contains("nicht reflektiert") })
    }

    @Test
    fun corsAuditDetectsOriginReflectionWithCredentialsAndCookieFlags() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = CorsAuditor().audit(
            "http://127.0.0.1:$port/api/data", emptyMap()
        ) { logs.add(it) }

        // Origin-Reflexion + Credentials → CRITICAL
        val refl = findings.firstOrNull { it.title.contains("Origin-Reflexion") }
        assertTrue("Origin-Reflexions-Finding erwartet: $findings", refl != null)
        assertEquals("Reflexion + Credentials → CRITICAL", Severity.CRITICAL, refl!!.severity)
        assertTrue(refl.evidence.contains("trpriv-probe.example"))
        assertTrue(refl.evidence.contains("Credentials: true"))

        // Cookie ohne HttpOnly/Secure/SameSite
        assertTrue(findings.any { it.title.contains("HttpOnly") && it.severity == Severity.HIGH })
        assertTrue(findings.any { it.title.contains("Secure") && it.severity == Severity.HIGH })
        assertTrue(findings.any { it.title.contains("SameSite") && it.severity == Severity.LOW })

        // Cookie-Wert anonymisiert – nur Name + Attribute als Evidence
        findings.filter { it.title.startsWith("Cookie") }.forEach {
            assertFalse("Cookie-Wert darf nicht in Evidence stehen: ${it.evidence}", it.evidence.contains("secret123"))
            assertTrue("Evidence soll Name + Attribute zeigen: ${it.evidence}", it.evidence.contains("sid=<redacted>"))
            assertTrue(it.evidence.contains("Path=/"))
        }
        assertTrue(logs.any { it.contains("Proben-Origin") })
    }

    @Test
    fun corsAuditFindsNothingOnResponseWithoutCorsHeaders() = runBlocking {
        val findings = CorsAuditor().audit(
            "http://127.0.0.1:$port/does-not-exist", emptyMap()
        ) { }
        assertTrue("404 ohne CORS-/Cookie-Header → keine Findings: $findings", findings.isEmpty())
    }

    @Test
    fun corsWildcardWithCredentialsEscalatesToHigh() = runBlocking {
        val findings = CorsAuditor().audit(
            "http://127.0.0.1:$port/api/open", emptyMap()
        ) { }

        val wildcard = findings.firstOrNull { it.title.contains("Wildcard") }
        assertTrue("Wildcard-Finding erwartet: $findings", wildcard != null)
        assertEquals("Wildcard + Credentials → HIGH", Severity.HIGH, wildcard!!.severity)
        assertTrue(wildcard.evidence.contains("Access-Control-Allow-Origin: *"))
        assertTrue(wildcard.evidence.contains("Credentials: true"))

        // Zwei Set-Cookie-Header → je 3 Cookie-Flags (HttpOnly/Secure/SameSite)
        val cookieFindings = findings.filter { it.title.startsWith("Cookie") }
        assertEquals("2 Cookies × 3 Flags", 6, cookieFindings.size)
        assertTrue(cookieFindings.any { it.title.contains("«sid»") })
        assertTrue(cookieFindings.any { it.title.contains("«theme»") })
        assertFalse("Cookie-Wert anonymisiert", cookieFindings.any { it.evidence.contains("opensesame") })
    }

    @Test
    fun corsNullOriginIsHigh() = runBlocking {
        val findings = CorsAuditor().audit(
            "http://127.0.0.1:$port/api/null", emptyMap()
        ) { }

        val nullFinding = findings.firstOrNull { it.title.contains("null") }
        assertTrue("ACAO-null-Finding erwartet: $findings", nullFinding != null)
        assertEquals("ACAO null → HIGH", Severity.HIGH, nullFinding!!.severity)
        assertTrue(nullFinding.evidence.contains("Access-Control-Allow-Origin: null"))
    }

    @Test
    fun encodedReflectionIsNoFinding() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = XssReflectionTester().test(
            "http://127.0.0.1:$port/?e=suche", emptyMap()
        ) { logs.add(it) }

        assertTrue("HTML-encoded Reflektion → kein Finding: $findings", findings.isEmpty())
        assertTrue(logs.any { it.contains("Output-Encoding aktiv") })
    }

    @Test
    fun toFindingsTitleContainsParameterForDeduplication() {
        val tester = XssReflectionTester()
        val mapped = tester.toFindings(
            listOf(
                XssReflectionTester.XssFinding(
                    url = "http://ziel.example/?q=1", param = "q",
                    context = "Text-Kontext", evidence = "…", severity = Severity.MEDIUM
                ),
                XssReflectionTester.XssFinding(
                    url = "http://ziel.example/?s=1", param = "s",
                    context = "Text-Kontext", evidence = "…", severity = Severity.MEDIUM
                )
            )
        )
        assertEquals(2, mapped.size)
        assertTrue("Titel muss den Parameter enthalten (Dedupe über target+title): ${mapped[0].title}",
            mapped[0].title.contains("q"))
        assertTrue(mapped[1].title.contains("s"))
        assertTrue(mapped[0].title != mapped[1].title)
    }
}
