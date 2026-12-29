package de.trpriv.app.core.web

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.UUID

/**
 * XSS-Reflexions-Detektor (nur Detektion + Evidence, NIE Ausführung):
 * injiziert pro GET-Parameter einen eindeutigen harmlosen alphanumerischen Marker
 * (plus ungefährliche Encoding-Sonde «&lt;&amp;» – kein ausführbarer Payload) und prüft,
 * ob der Marker im Response-Body reflektiert wird. Die Kontext-Analyse der Fundstelle
 * (JS-/Attribut-/Text-Kontext) bestimmt den Schweregrad; HTML-encodierte Reflektionen
 * werden nicht als Finding gewertet (nur Log-Hinweis «Output-Encoding aktiv»).
 * Für autorisierte Ziele.
 */
class XssReflectionTester {

    data class XssFinding(
        val url: String,
        val param: String,
        val context: String,
        val evidence: String,
        val severity: Severity
    )

    suspend fun test(
        rawUrl: String,
        extraHeaders: Map<String, String>,
        onLog: suspend (String) -> Unit
    ): List<XssFinding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<XssFinding>()
        val url = rawUrl.trim()

        val qIdx = url.indexOf('?')
        if (qIdx < 0 || qIdx == url.length - 1) {
            onLog("URL enthält keinen Query-String – GET-Parameter nötig (z. B. ?q=1).")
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

        // Eindeutiges Marker-Präfix pro Testlauf: Reflektion ist zweifelsfrei zuzuordnen.
        val salt = (1..5).map { "abcdefghijklmnopqrstuvwxyz0123456789".random() }.joinToString("")

        for ((index, param) in params.withIndex()) {
            val (name, _) = param
            val marker = MARKER_BASE + salt + index // eindeutig pro Parameter und Lauf
            val probe = marker + ENCODING_PROBE      // harmlos: kein ausführbarer Payload
            val testUrl = replaceParam(base, params, name, probe)
            onLog("-- Parameter: $name (Marker $marker)")

            val resp = fetch(testUrl, extraHeaders)
            if (resp == null) {
                onLog("Ziel nicht erreichbar.")
                continue
            }
            onLog("Antwort: HTTP ${resp.status}, ${resp.body.length} Zeichen")

            if (!resp.body.contains(marker)) {
                onLog("Marker wird nicht reflektiert.")
                continue
            }
            if (isEncodedReflection(resp.body, marker)) {
                onLog("[i] Reflektion HTML-encoded (&lt;/&amp;) – Output-Encoding aktiv, kein Finding.")
                continue
            }
            val ctx = reflectionContext(resp.body, marker) ?: continue
            val evidence = snippetAround(resp.body, marker)
            findings += XssFinding(
                url = testUrl, param = name,
                context = ctx.label, evidence = evidence, severity = ctx.severity
            )
            onLog("[!] Reflexion erkannt: ${ctx.label} (${ctx.severity})")
        }

        if (findings.isEmpty()) {
            onLog("Keine ungefilterten Reflektionen gefunden (heuristische Prüfung).")
        }
        findings
    }

    /** Mappt die Funde in persistierbare Findings (für die Campaign). */
    fun toFindings(xssFindings: List<XssFinding>): List<Finding> = xssFindings.map { x ->
        Finding(
            id = UUID.randomUUID().toString(),
            target = hostOf(x.url),
            title = "XSS-Reflexion: ${x.param} (${x.context})",
            severity = x.severity,
            description = "Parameter «${x.param}» wird ungefiltert reflektiert (Kontext: ${x.context}).",
            evidence = x.evidence,
            recommendation = recommendationFor(x.context),
            createdAt = System.currentTimeMillis()
        )
    }

    private fun recommendationFor(context: String): String = when {
        context.startsWith("JS-Kontext") ->
            "Im JS-Kontext kontextgerecht escapen (z. B. JSON-Serialisierung mit Escaping, " +
                "encodeURIComponent), keine String-Konkatenation von Nutzereingaben in Skripten; " +
                "CSP als zweite Verteidigungslinie."
        context.startsWith("Attribut-Kontext") ->
            "Attributwerte HTML-encoden (inkl. Anführungszeichen) oder Werte über eine " +
                "Allow-Liste validieren; keine ungeschützten value/href-Attribute."
        else ->
            "HTML-Output-Encoding für alle nutzergesteuerten Werte aktivieren " +
                "(z. B. < zu &lt;); Content-Security-Policy ergänzen."
    }

    private fun snippetAround(body: String, marker: String): String {
        val idx = body.indexOf(marker)
        if (idx < 0) return marker
        val from = (idx - 40).coerceAtLeast(0)
        val to = (idx + marker.length + 40).coerceAtMost(body.length)
        return "…" + body.substring(from, to).replace('\n', ' ').replace('\r', ' ') + "…"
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

    private fun hostOf(url: String): String =
        runCatching { URL(url).host }.getOrDefault(url.substringBefore('?'))

    private data class Resp(val status: Int, val body: String)

    private fun fetch(url: String, extraHeaders: Map<String, String>): Resp? = runCatching {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            conn.instanceFollowRedirects = false
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "TRpriv-XSS-Probe/0.1 (authorized engagement)")
            extraHeaders.forEach { (k, v) ->
                if (k.isNotBlank() && v.isNotBlank()) conn.setRequestProperty(k, v)
            }
            val status = conn.responseCode
            val body = runCatching {
                (if (status in 200..399) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            }.getOrDefault("")
            Resp(status, body.take(200_000))
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    companion object {
        /** Harmloser, eindeutiger Marker (rein alphanumerisch, nicht ausführbar). */
        const val MARKER_BASE = "trprivx9q2z"

        /** Encoding-Sonde: prüft, ob die Ausgabe HTML-encoded wird (&lt; statt <). */
        private const val ENCODING_PROBE = "<&>"
    }
}

/** Kontext einer Reflektionsstelle (Label + abgeleitete Severity). */
internal data class XssContext(
    val label: String,
    val severity: Severity
)

/**
 * Klassifiziert den Kontext, in dem [marker] in [body] reflektiert wird:
 * a) <script>-Block/JS-String bzw. Event-Handler-Attribut → CRITICAL (JS-Kontext),
 * b) HTML-Attributwert (innerhalb eines Tags) → HIGH (Attribut-Kontext),
 * c) Text zwischen Tags → MEDIUM (nur mit Markup-Ausbruch ausnutzbar).
 * Rückgabe null, wenn der Marker nicht (bzw. nur HTML-encoded) vorkommt.
 */
internal fun reflectionContext(body: String, marker: String): XssContext? {
    if (isEncodedReflection(body, marker)) return null
    val idx = body.indexOf(marker)
    if (idx < 0) return null
    return when {
        inScriptBlock(body, idx) ->
            XssContext("JS-Kontext", Severity.CRITICAL)
        insideOpenTag(body, idx) && inJsAttribute(body, idx) ->
            XssContext("JS-Kontext", Severity.CRITICAL)
        insideOpenTag(body, idx) ->
            XssContext("Attribut-Kontext", Severity.HIGH)
        else ->
            XssContext("Text-Kontext, nur mit Markup-Ausbruch ausnutzbar", Severity.MEDIUM)
    }
}

/**
 * true, wenn der Marker nur HTML-encoded erscheint – d. h. der Ausgabe der
 * Encoding-Sonde folgt unmittelbar &lt;/&amp;/&gt; (bzw. numerisch &#60;).
 */
internal fun isEncodedReflection(body: String, marker: String): Boolean {
    val idx = body.indexOf(marker)
    if (idx < 0) return false
    val after = body.substring(idx + marker.length, (idx + marker.length + 12).coerceAtMost(body.length))
        .lowercase()
    return after.startsWith("&lt;") || after.startsWith("&amp;") || after.startsWith("&gt;") ||
        after.startsWith("&#60;") || after.startsWith("&#38;") || after.startsWith("&#62;") ||
        after.startsWith("&#x3c;") || after.startsWith("&#x26;") || after.startsWith("&#x3e;")
}

/**
 * true, wenn [idx] innerhalb des Script-Contents eines <script>-Blocks liegt
 * (inkl. JS-Strings). Ein Marker im öffnenden Tag selbst (z. B. src="…") gilt nicht –
 * das ist Attribut-Kontext.
 */
internal fun inScriptBlock(body: String, idx: Int): Boolean {
    val lastOpen = body.lastIndexOf("<script", idx)
    if (lastOpen < 0) return false
    if (body.lastIndexOf("</script", idx) >= lastOpen) return false
    // Das öffnende Tag muss vor idx geschlossen sein, sonst sind wir im Attribut-Bereich.
    val openTagEnd = body.indexOf('>', lastOpen)
    return openTagEnd in (lastOpen + 1)..<idx
}

/**
 * true, wenn [idx] in einem Event-Handler-Attribut (on…) oder einer javascript:-URL
 * innerhalb eines Tags steht – der Wert wird direkt als JS interpretiert (JS-Kontext).
 */
internal fun inJsAttribute(body: String, idx: Int): Boolean {
    val lastLt = body.lastIndexOf('<', idx)
    if (lastLt < 0) return false
    val tagPrefix = body.substring(lastLt, idx)
    return Regex("""\bon[a-zA-Z]+\s*=\s*(?:"[^"]*|'[^']*)$""").containsMatchIn(tagPrefix) ||
        Regex("""=\s*["']javascript:""").containsMatchIn(tagPrefix)
}

/** true, wenn [idx] innerhalb eines offenen Tags liegt (Attributwert-Bereich). */
internal fun insideOpenTag(body: String, idx: Int): Boolean {
    val lastLt = body.lastIndexOf('<', idx)
    if (lastLt < 0) return false
    val lastGt = body.lastIndexOf('>', idx)
    return lastGt < lastLt
}
