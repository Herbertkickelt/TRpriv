package de.trpriv.app.core.selftest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URL

/** Startet den lokalen Testserver und prüft die verwundbaren Endpunkte per echtem HTTP. */
class LocalTestServerTest {

    private fun get(path: String): Pair<Int, String> {
        val conn = URL("http://127.0.0.1:${LocalTestServer.boundPort}$path").openConnection() as HttpURLConnection
        conn.connectTimeout = 3000
        conn.readTimeout = 3000
        try {
            val status = conn.responseCode
            val body = (if (status in 200..399) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            return status to body
        } finally {
            conn.disconnect()
        }
    }

    @Test
    fun serverServesVulnerableEndpointsOnLocalhostOnly() {
        val port = LocalTestServer.start()
        assertTrue("Server muss starten", port > 0)
        try {
            // Header enthält „verwundbare" Software fürs Banner-Matching
            val (rootStatus, _) = get("/")
            assertEquals(200, rootStatus)

            val (envStatus, envBody) = get("/.env")
            assertEquals(200, envStatus)
            assertTrue(envBody.contains("DB_PASSWORD"))

            val (actuatorStatus, actuatorBody) = get("/actuator/env")
            assertEquals(200, actuatorStatus)
            assertTrue(actuatorBody.contains("propertySources"))

            val (phpStatus, _) = get("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php")
            assertEquals(200, phpStatus)

            val (consoleStatus, consoleBody) = get("/console")
            assertEquals(200, consoleStatus)
            assertTrue(consoleBody.contains("Werkzeug"))

            val (sqliStatus, sqliBody) = get("/?id=1'%20AND%20'1'='1")
            assertEquals(200, sqliStatus)
            assertTrue(sqliBody.contains("error in your sql syntax"))

            val (nfStatus, _) = get("/does-not-exist")
            assertEquals(404, nfStatus)
        } finally {
            LocalTestServer.stop()
        }
        assertFalse(LocalTestServer.isRunning)
    }
}
