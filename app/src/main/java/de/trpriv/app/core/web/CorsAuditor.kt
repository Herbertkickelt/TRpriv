package de.trpriv.app.core.web

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

/**
 * CORS- & Cookie-Härte-Audit (nur GET, kein Preflight):
 * sendet eine GET-Anfrage mit Proben-Origin (Origin: https://trpriv-probe.example)
 * und bewertet Access-Control-Allow-Origin/-Credentials sowie die Cookie-Flags
 * (HttpOnly/Secure/SameSite) aus Set-Cookie-Headern derselben Antwort.
 * Nur Detektion + Evidence – für autorisierte Ziele.
 */
class CorsAuditor {

    data class CorsFinding(
        val url: String,
        val title: String,
        val evidence: String,
        val recommendation: String,
        val severity: Severity
    )

    suspend fun audit(
        rawUrl: String,
        extraHeaders: Map<String, String>,
        onLog: suspend (String) -> Unit
    ): List<CorsFinding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<CorsFinding>()
        val url = rawUrl.trim()
        if (url.isBlank()) {
            onLog("Keine URL angegeben.")
            return@withContext findings
        }

        onLog("GET $url")
        onLog("Proben-Origin: $PROBE_ORIGIN (kein Preflight, nur GET)")
        val resp = fetch(url, extraHeaders)
            ?: run {
                onLog("Ziel nicht erreichbar.")
                return@withContext findings
            }
        onLog("Antwort: HTTP ${resp.status}, ${resp.body.length} Zeichen")

        // 1) CORS-Header bewerten
        val acao = resp.headers[HEADER_ACAO]
        val acac = resp.headers[HEADER_ACAC]
        val credentials = acac?.equals("true", ignoreCase = true) == true
        if (acao == null) {
            onLog("Kein Access-Control-Allow-Origin-Header gesetzt – keine CORS-Fehlkonfiguration erkennbar.")
        } else {
            onLog("ACAO: $acao" + (if (credentials) " · ACAC: true" else ""))
            when {
                acao.trim() == "*" -> {
                    val sev = if (credentials) Severity.MEDIUM.upgrade() else Severity.MEDIUM
                    findings += CorsFinding(
                        url = url,
                        title = "CORS: Wildcard ACAO (*)",
                        evidence = "Access-Control-Allow-Origin: *" +
                            (if (credentials) "; Access-Control-Allow-Credentials: true" else ""),
                        recommendation = "ACAO auf explizite, vertraute Origins beschränken – " +
                            "keine Wildcard, insbesondere nicht zusammen mit Credentials.",
                        severity = sev
                    )
                    onLog("[!] Wildcard-ACAO erkannt (${sev})")
                }
                acao.trim().equals(PROBE_ORIGIN, ignoreCase = true) -> {
                    val sev = if (credentials) Severity.HIGH.upgrade() else Severity.HIGH
                    findings += CorsFinding(
                        url = url,
                        title = "CORS: Origin-Reflexion" +
                            (if (credentials) " mit Credentials" else ""),
                        evidence = "Access-Control-Allow-Origin: $acao" +
                            (if (credentials) "; Access-Control-Allow-Credentials: true" else ""),
                        recommendation = "Ursprungs-Domäne validieren (Allow-Liste) statt die " +
                            "Anfrage-Origin zu reflektieren; niemals beliebige Origins mit " +
                            "Credentials kombinieren.",
                        severity = sev
                    )
                    onLog("[!] Proben-Origin wird reflektiert (${sev})")
                }
                acao.trim().equals("null", ignoreCase = true) -> {
                    val sev = if (credentials) Severity.HIGH.upgrade() else Severity.HIGH
                    findings += CorsFinding(
                        url = url,
                        title = "CORS: ACAO «null»",
                        evidence = "Access-Control-Allow-Origin: null" +
                            (if (credentials) "; Access-Control-Allow-Credentials: true" else ""),
                        recommendation = "«null» nie als ACAO-Wert akzeptieren (u. a. über Sandbox-" +
                            "Iframes erzwingbar); explizite Allow-Liste verwenden.",
                        severity = sev
                    )
                    onLog("[!] ACAO «null» erkannt (${sev})")
                }
                else -> onLog("ACAO weder Wildcard noch Proben-Origin – plausibel OK.")
            }
        }

        // 2) Cookie-Flags aus derselben GET-Response
        val cookies = resp.setCookies
        if (cookies.isEmpty()) {
            onLog("Keine Set-Cookie-Header in der Antwort.")
        } else {
            onLog("${cookies.size} Set-Cookie-Header gefunden – prüfe Flags (HttpOnly/Secure/SameSite).")
            for (raw in cookies) {
                findings += cookieFindings(url, raw)
            }
        }

        if (findings.isEmpty()) {
            onLog("Keine CORS- oder Cookie-Schwachstellen gefunden.")
        }
        findings
    }

    /** Mappt die Funde in persistierbare Findings (für die Campaign). */
    fun toFindings(corsFindings: List<CorsFinding>): List<Finding> = corsFindings.map { c ->
        Finding(
            id = UUID.randomUUID().toString(),
            target = hostOf(c.url),
            title = c.title,
            severity = c.severity,
            description = "Festgestellt beim Web-Härte-Check (CORS-/Cookie-Audit) von " +
                c.url.substringBefore('?').take(120) + ".",
            evidence = c.evidence,
            recommendation = c.recommendation,
            createdAt = System.currentTimeMillis()
        )
    }

    /** Prüft einen rohen Set-Cookie-String auf fehlende Härtungs-Flags. */
    private fun cookieFindings(url: String, raw: String): List<CorsFinding> {
        val name = raw.substringBefore(';').substringBefore('=').trim().ifEmpty { "(unbenannt)" }
        val evidence = anonymizedCookie(raw)
        val attrs = raw.split(';').drop(1)
            .map { it.trim().lowercase() }
            .filter { it.isNotBlank() }
        val out = mutableListOf<CorsFinding>()

        if (attrs.none { it == "httponly" }) {
            out += CorsFinding(
                url = url, title = "Cookie «$name» ohne HttpOnly-Flag",
                evidence = evidence,
                recommendation = "HttpOnly setzen, damit JavaScript (document.cookie) " +
                    "das Cookie nicht auslesen kann (XSS-Impact-Reduktion).",
                severity = Severity.HIGH
            )
        }
        if (attrs.none { it == "secure" }) {
            out += CorsFinding(
                url = url, title = "Cookie «$name» ohne Secure-Flag",
                evidence = evidence,
                recommendation = "Secure setzen, damit das Cookie ausschließlich über " +
                    "HTTPS (TLS) übertragen wird.",
                severity = Severity.HIGH
            )
        }
        if (attrs.none { it.startsWith("samesite") }) {
            out += CorsFinding(
                url = url, title = "Cookie «$name» ohne SameSite-Flag",
                evidence = evidence,
                recommendation = "SameSite=Lax oder Strict setzen (Schutz vor CSRF-Requests).",
                severity = Severity.LOW
            )
        }
        return out
    }

    /** Anonymisiert den Cookie-Wert, zeigt nur Name + Attribute (kein Wert-Leak). */
    private fun anonymizedCookie(raw: String): String {
        val name = raw.substringBefore(';').substringBefore('=').trim()
        val attrs = raw.split(';').drop(1).joinToString("; ") { it.trim() }
        return buildString {
            append("Set-Cookie: ").append(name).append("=<redacted>")
            if (attrs.isNotBlank()) append("; ").append(attrs)
        }
    }

    /** Severity eine Stufe hoch, maximal CRITICAL (bei Credentials: true). */
    private fun Severity.upgrade(): Severity = when (this) {
        Severity.LOW -> Severity.MEDIUM
        Severity.MEDIUM -> Severity.HIGH
        Severity.HIGH -> Severity.CRITICAL
        else -> this
    }

    private fun hostOf(url: String): String =
        runCatching { URL(url).host }.getOrDefault(url.substringBefore('?'))

    private data class Resp(
        val status: Int,
        val body: String,
        val headers: Map<String, String>,
        val setCookies: List<String>
    )

    private fun fetch(url: String, extraHeaders: Map<String, String>): Resp? = runCatching {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            conn.instanceFollowRedirects = false
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "TRpriv-CORS-Probe/0.1 (authorized engagement)")
            conn.setRequestProperty("Origin", PROBE_ORIGIN)
            extraHeaders.forEach { (k, v) ->
                if (k.isNotBlank() && v.isNotBlank()) conn.setRequestProperty(k, v)
            }
            val status = conn.responseCode
            val body = runCatching {
                (if (status in 200..399) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            }.getOrDefault("")
            // headerFields liefert Listen – Set-Cookie kann mehrfach auftreten!
            val headers = mutableMapOf<String, String>()
            val setCookies = mutableListOf<String>()
            for ((key, values) in conn.headerFields) {
                if (key == null || values.isEmpty()) continue
                when (key.lowercase()) {
                    HEADER_SET_COOKIE -> setCookies += values
                    else -> headers[key.lowercase()] = values.first()
                }
            }
            Resp(status, body.take(50_000), headers, setCookies)
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    companion object {
        /** Proben-Origin (Domain existiert bewusst nicht, wird nur reflektiert). */
        const val PROBE_ORIGIN = "https://trpriv-probe.example"

        private const val HEADER_ACAO = "access-control-allow-origin"
        private const val HEADER_ACAC = "access-control-allow-credentials"
        private const val HEADER_SET_COOKIE = "set-cookie"
    }
}
