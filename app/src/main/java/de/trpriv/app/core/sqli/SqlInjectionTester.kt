package de.trpriv.app.core.sqli

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.UUID

/**
 * Heuristischer SQL-Injection-Detektor (nur Detektion + Evidence, keine Datenextraktion):
 * fehlerbasiert (DBMS-Kennung: MySQL, MariaDB, MSSQL, PostgreSQL inkl. psycopg2, Oracle,
 * SQLite, Java/Hibernate, PHP/PDO, H2), boolesbasiert (String- und numerische Variante)
 * sowie zeitbasiert. Für autorisierte Ziele.
 */
class SqlInjectionTester {

    data class SqlFinding(
        val url: String,
        val param: String,
        val technique: String,
        val payload: String,
        val evidence: String,
        val severity: Severity
    )

    private val errorPatterns = listOf(
        // MariaDB VOR MySQL: die MariaDB-Meldung enthält auch «you have an error in your sql syntax»
        "check the manual that corresponds to your mariadb" to "MariaDB",
        "you have an error in your sql syntax" to "MySQL",
        "warning.*mysql_" to "MySQL",
        "warning.*mysqli_" to "MySQL",
        "sqlexception|sqlgrammarexception" to "Java/Hibernate",
        "pdoexception|uncaught.*pdo" to "PHP/PDO",
        "psycopg2" to "PostgreSQL (psycopg2)",
        "syntax error in sql statement" to "H2",
        "unclosed quotation mark after the character string" to "MSSQL",
        "microsoft sql native client" to "MSSQL",
        "syntax error at or near" to "PostgreSQL",
        "unterminated quoted string" to "PostgreSQL",
        "quoted string not properly terminated" to "Oracle",
        "ora-[0-9]{4,5}" to "Oracle",
        "sqlite3?::(query|exec)" to "SQLite",
        "sqlite_error" to "SQLite",
        "\\bsql syntax\\b" to "generisch"
    ).map { Regex(it.first, RegexOption.IGNORE_CASE) to it.second }

    private val errorPayloads = listOf("'", "\"", "')", "' AND '1'='1")

    private val timePayloads = listOf(
        "' AND SLEEP(5)-- " to "MySQL",
        " AND SLEEP(5)-- " to "MySQL",
        "'; WAITFOR DELAY '0:0:5'-- " to "MSSQL",
        "' || pg_sleep(5)-- " to "PostgreSQL"
    )

    private data class Resp(val status: Int, val body: String, val ms: Long)

    suspend fun test(
        rawUrl: String,
        extraHeaders: Map<String, String>,
        onLog: suspend (String) -> Unit
    ): List<SqlFinding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<SqlFinding>()
        val url = rawUrl.trim()

        val qIdx = url.indexOf('?')
        if (qIdx < 0 || qIdx == url.length - 1) {
            onLog("URL enthält keinen Query-String – GET-Parameter nötig (z. B. ?id=1).")
            return@withContext findings
        }
        val base = url.substring(0, qIdx)
        val params = url.substring(qIdx + 1).split('&')
            .filter { it.contains('=') }
            .map { it.substringBefore('=') to it.substringAfter('=') }
        if (params.isEmpty()) {
            onLog("Keine Parameter mit Wert gefunden.")
            return@withContext findings
        }

        val baseline = fetch(url, extraHeaders)
            ?: run {
                onLog("Ziel nicht erreichbar.")
                return@withContext findings
            }
        onLog("Baseline: HTTP ${baseline.status}, ${baseline.body.length} Zeichen, ${baseline.ms} ms")

        for ((name, value) in params) {
            onLog("-- Parameter: $name")

            // 1) Fehlerbasiert
            var errorFound = false
            for (p in errorPayloads) {
                val testUrl = replaceParam(base, params, name, value + p)
                val resp = fetch(testUrl, extraHeaders) ?: continue
                val hit = errorPatterns.firstOrNull { it.first.containsMatchIn(resp.body) }
                if (hit != null) {
                    val line = resp.body.lineSequence()
                        .firstOrNull { l -> hit.first.containsMatchIn(l) }
                        ?.trim()?.take(200) ?: "Fehlermeldung erkannt"
                    findings += SqlFinding(
                        url = testUrl, param = name,
                        technique = "Fehlerbasiert (${hit.second})",
                        payload = value + p, evidence = line, severity = Severity.HIGH
                    )
                    onLog("[!] SQL-Fehler erkannt: $line")
                    errorFound = true
                    break
                }
            }
            if (errorFound) continue

            // 2) Boolesbasiert: erst String-Variante, dann numerisch (nur wenn String nichts fand)
            val t = fetch(replaceParam(base, params, name, value + "' AND '1'='1"), extraHeaders)
            val f = fetch(replaceParam(base, params, name, value + "' AND '1'='2"), extraHeaders)
            var boolFound = false
            if (t != null && f != null) {
                val nb = normalize(baseline.body)
                val nt = normalize(t.body)
                val nf = normalize(f.body)
                if (nt == nb && nf != nb && nf != nt) {
                    findings += SqlFinding(
                        url = replaceParam(base, params, name, value + "' AND '1'='2"),
                        param = name, technique = "Boolesbasiert",
                        payload = value + "' AND '1'='2",
                        evidence = "TRUE-Payload entspricht Baseline (${t.body.length} Z), " +
                            "FALSE weicht ab (${f.body.length} Z)",
                        severity = Severity.CRITICAL
                    )
                    onLog("[!] Boolesche Differenz erkannt ($name)")
                    boolFound = true
                }
            }
            // Numerische Variante (z. B. ?id=1 ohne Quotes): nur wenn die String-Variante
            // nichts fand – verhindert doppelte Findings für denselben Parameter.
            if (!boolFound) {
                val tn = fetch(replaceParam(base, params, name, value + " AND 1=1"), extraHeaders)
                val fn = fetch(replaceParam(base, params, name, value + " AND 1=2"), extraHeaders)
                if (tn != null && fn != null) {
                    val nb = normalize(baseline.body)
                    val ntn = normalize(tn.body)
                    val nfn = normalize(fn.body)
                    if (ntn == nb && nfn != nb && nfn != ntn) {
                        findings += SqlFinding(
                            url = replaceParam(base, params, name, value + " AND 1=2"),
                            param = name, technique = "Boolesbasiert (numerisch)",
                            payload = value + " AND 1=2",
                            evidence = "TRUE-Payload entspricht Baseline (${tn.body.length} Z), " +
                                "FALSE weicht ab (${fn.body.length} Z)",
                            severity = Severity.CRITICAL
                        )
                        onLog("[!] Numerische boolesche Differenz erkannt ($name)")
                    }
                }
            }

            // 3) Zeitbasiert
            for ((p, db) in timePayloads) {
                val t0 = System.currentTimeMillis()
                val resp = fetch(replaceParam(base, params, name, value + p), extraHeaders)
                val dt = System.currentTimeMillis() - t0
                if (resp != null && dt >= 4000) {
                    findings += SqlFinding(
                        url = replaceParam(base, params, name, value + p),
                        param = name, technique = "Zeitbasiert ($db)",
                        payload = value + p,
                        evidence = "Antwortzeit ${dt / 1000}s (Baseline ${baseline.ms} ms)",
                        severity = Severity.CRITICAL
                    )
                    onLog("[!] Verzögerung ${dt / 1000}s bei $name ($db-Payload)")
                    break
                }
            }
        }

        if (findings.isEmpty()) {
            onLog("Keine SQL-Injection-Signaturen gefunden (heuristische Prüfung).")
        }
        findings
    }

    /** Mappt die Funde in persistierbare Findings (für die Campaign). */
    fun toFindings(sqlFindings: List<SqlFinding>): List<Finding> = sqlFindings.map { s ->
        Finding(
            id = UUID.randomUUID().toString(),
            target = s.url.substringBefore('?'),
            title = "SQL-Injection (${s.technique})",
            severity = s.severity,
            description = "Parameter «${s.param}» ist injizierbar: ${s.technique}.",
            evidence = "Payload: ${s.payload} · Reaktion: ${s.evidence}",
            recommendation = "Parametrisierte Statements (Prepared Statements) verwenden, " +
                "Input validieren, Fehlermeldungen unterdrücken.",
            createdAt = System.currentTimeMillis()
        )
    }

    private fun replaceParam(
        base: String,
        params: List<Pair<String, String>>,
        name: String,
        newValue: String
    ): String = base + "?" + params.joinToString("&") { (n, v) ->
        if (n == name) n + "=" + enc(newValue) else n + "=" + v
    }

    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")

    private fun normalize(body: String): String =
        body.lowercase().replace(Regex("[0-9]+"), "N")

    private fun fetch(url: String, extraHeaders: Map<String, String>): Resp? = runCatching {
        val t0 = System.currentTimeMillis()
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "TRpriv-SQLi-Probe/0.2 (authorized engagement)")
            extraHeaders.forEach { (k, v) ->
                if (k.isNotBlank() && v.isNotBlank()) conn.setRequestProperty(k, v)
            }
            val status = conn.responseCode
            val body = runCatching {
                (if (status in 200..399) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            }.getOrDefault("")
            Resp(status, body.take(200_000), System.currentTimeMillis() - t0)
        } finally {
            conn.disconnect()
        }
    }.getOrNull()
}
