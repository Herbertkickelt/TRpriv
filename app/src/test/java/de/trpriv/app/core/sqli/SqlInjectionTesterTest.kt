package de.trpriv.app.core.sqli

import de.trpriv.app.core.selftest.LocalTestServer
import de.trpriv.app.data.Severity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * E2E-Test der SQLi-Heuristik gegen den lokalen Selbsttest-Server:
 * fehlerbasierter Pfad auf ?id=1 – der Tester injiziert die Quotes selbst,
 * die Server-Route antwortet darauf mit «you have an error in your sql syntax».
 */
class SqlInjectionTesterTest {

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
    fun detectsErrorBasedMySqlInjectionOnIdParam() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = SqlInjectionTester().test(
            "http://127.0.0.1:$port/?id=1", emptyMap()
        ) { logs.add(it) }

        // Keine doppelten Findings (Booles-/Zeit-Varianten laufen nach Fehler-Fund nicht mehr)
        assertEquals("Genau 1 Finding erwartet: $findings", 1, findings.size)
        val f = findings.first()
        assertEquals("id", f.param)
        assertTrue("MySQL-Kennung erwartet: ${f.technique}", f.technique.contains("MySQL"))
        assertEquals("Fehlerbasiert → HIGH", Severity.HIGH, f.severity)
        assertTrue("Evidence nicht leer", f.evidence.isNotBlank())
        assertTrue(
            "Evidence soll die SQL-Fehlermeldung enthalten: ${f.evidence}",
            f.evidence.contains("sql syntax", ignoreCase = true)
        )
        assertTrue(logs.any { it.contains("SQL-Fehler erkannt") })
    }

    @Test
    fun detectsNumericBooleanBasedInjectionOnNParam() = runBlocking {
        val findings = SqlInjectionTester().test(
            "http://127.0.0.1:$port/?n=1", emptyMap()
        ) { }

        // Genau das numerisch boolesbasierte Finding (String-Variante muss leer bleiben:
        // TRUE/FALSE-String-Payloads liefern beide «Item leer» ≠ Baseline)
        assertEquals("Genau 1 Finding erwartet: $findings", 1, findings.size)
        val f = findings.first()
        assertEquals("n", f.param)
        assertEquals("Boolesbasiert (numerisch)", f.technique)
        assertEquals("Boolesbasiert → CRITICAL", Severity.CRITICAL, f.severity)
        assertTrue("Payload im Finding: ${f.payload}", f.payload.contains("1 AND 1=2"))
    }

    @Test
    fun findsNothingOnStaticQueryParam() = runBlocking {
        val findings = SqlInjectionTester().test(
            "http://127.0.0.1:$port/?x=1", emptyMap()
        ) { }

        assertTrue("Statische Antwort → keine Findings: $findings", findings.isEmpty())
    }
}
