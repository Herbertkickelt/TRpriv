package de.trpriv.app.core.web

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

/**
 * CMS-/Technologie-Fingerprint (nur GET, nur Detektion + Evidence):
 * holt die Ziel-URL und wertet aus
 *  a) HTML-Meta-Tag «generator» (WordPress, Joomla, Drupal, TYPO3 – inkl. Version),
 *  b) Header «X-Powered-By» (PHP, Express, ASP.NET, Servlet … – inkl. Version),
 *  c) Set-Cookie-Namen (PHPSESSID, JSESSIONID, wp-settings-*, laravel_session,
 *     csrftoken – nur Produkt, keine Version).
 * Ergänzend max. drei GET-only-Versionssonden (readme.html, administrator/manifest.xml,
 * CHANGELOG.txt). Version offengelegt → LOW (erleichtert gezielte Angriffe),
 * nur Produkt erkannt → INFO. Für autorisierte Ziele.
 */
class CmsFingerprinter {

    data class TechFinding(
        val url: String,
        val product: String,
        val version: String,
        val evidence: String,
        val severity: Severity
    )

    /** Aggregiert pro Produkt die beste Version + alle Evidence-Quellen. */
    private class Agg {
        var version: String = ""
        val sources = mutableListOf<String>()

        fun add(version: String, source: String) {
            if (version.isNotBlank() && this.version.isBlank()) this.version = version
            if (source !in sources) sources += source
        }
    }

    suspend fun fingerprint(
        rawUrl: String,
        extraHeaders: Map<String, String>,
        onLog: suspend (String) -> Unit
    ): List<TechFinding> = withContext(Dispatchers.IO) {
        val out = mutableListOf<TechFinding>()
        var url = rawUrl.trim()
        if (url.isBlank()) {
            onLog("Keine URL angegeben.")
            return@withContext out
        }
        if (!url.startsWith("http")) url = "http://$url"

        onLog("GET $url")
        val resp = fetch(url, extraHeaders)
            ?: run {
                onLog("Ziel nicht erreichbar.")
                return@withContext out
            }
        onLog("Antwort: HTTP ${resp.status}, ${resp.body.length} Zeichen")

        val detected = mutableMapOf<String, Agg>()

        // a) HTML-Meta-Generator (z. B. <meta name="generator" content="WordPress 5.3.2">)
        val generator = generatorContent(resp.body)
        if (generator == null) {
            onLog("Kein Meta-Generator-Tag im HTML.")
        } else {
            onLog("Meta-Generator: «$generator»")
            generatorProduct(generator)?.let { (product, version) ->
                detected.getOrPut(product) { Agg() }.add(version, "Meta-Generator: $generator")
                onLog("[i] $product${versionSuffix(version)} erkannt (Meta-Generator)")
            }
        }

        // b) X-Powered-By-Header (z. B. PHP/7.1.33, Express, ASP.NET, Servlet/3.0)
        val powered = resp.headers[HEADER_X_POWERED_BY]
        if (powered.isNullOrBlank()) {
            onLog("Kein X-Powered-By-Header gesetzt.")
        } else {
            onLog("X-Powered-By: $powered")
            val (product, version) = poweredProduct(powered)
            detected.getOrPut(product) { Agg() }.add(version, "X-Powered-By: $powered")
            onLog("[i] $product${versionSuffix(version)} erkannt (X-Powered-By)")
        }

        // c) Set-Cookie-Namen (headerFields-Liste – mehrere Cookies möglich)
        if (resp.setCookies.isEmpty()) {
            onLog("Keine Set-Cookie-Header in der Antwort.")
        } else {
            for (raw in resp.setCookies) {
                val name = cookieName(raw)
                val product = cookieProduct(name) ?: continue
                detected.getOrPut(product) { Agg() }.add("", "Cookie: $name")
                onLog("[i] $product erkannt (Cookie $name)")
            }
        }

        // d) GET-only-Versionssonden (max. 3, relativ zum Pfad-Stamm der URL)
        val probeBase = url.substringBefore('?').let { if (it.endsWith("/")) it else "$it/" }
        for (probe in PROBES) {
            val probeUrl = probeBase + probe.path
            onLog("Versionssonde: GET $probeUrl")
            val pres = fetch(probeUrl, extraHeaders)
            if (pres == null) {
                onLog("Sonde nicht erreichbar.")
                continue
            }
            if (pres.status != 200) {
                onLog("HTTP ${pres.status} – Sonde übersprungen.")
                continue
            }
            val match = probe.pattern.find(pres.body) ?: run {
                onLog("Kein Versionshinweis im Body.")
                continue
            }
            val version = match.groupValues[1]
            detected.getOrPut(probe.product) { Agg() }
                .add(version, "${probe.path}: ${match.value}")
            onLog("[i] ${probe.product} $version erkannt (${probe.path})")
        }

        for ((product, agg) in detected) {
            out += TechFinding(
                url = url,
                product = product,
                version = agg.version,
                evidence = agg.sources.joinToString("; "),
                severity = if (agg.version.isBlank()) Severity.INFO else Severity.LOW
            )
        }
        if (out.isEmpty()) {
            onLog("Keine CMS-/Technologie-Signaturen erkannt.")
        } else {
            out.sortWith(compareBy({ it.severity.ordinal }, { it.product }))
            onLog(
                "[i] ${out.size} Produkt(e) erkannt: " +
                    out.joinToString(", ") { f -> f.product + versionSuffix(f.version) }
            )
        }
        out
    }

    /** Mappt die Funde in persistierbare Findings (für die Campaign). */
    fun toFindings(techFindings: List<TechFinding>): List<Finding> = techFindings.map { t ->
        val versioned = t.version.isNotBlank()
        Finding(
            id = UUID.randomUUID().toString(),
            target = hostOf(t.url),
            title = "CMS-/Tech-Fingerprint: ${t.product}" + (if (versioned) " ${t.version}" else ""),
            severity = t.severity,
            description = if (versioned)
                "Produkt «${t.product}» in Version ${t.version} offengelegt – die " +
                    "Versionsinformation erleichtert gezielte Angriffe (passende Exploits/POCs)."
            else
                "Technologie «${t.product}» erkennbar (keine konkrete Version offengelegt).",
            evidence = t.evidence,
            recommendation = if (versioned)
                "Versionsinformationen entfernen (Meta-Generator-Tag, X-Powered-By-Header, " +
                    "readme-/Changelog-Dateien löschen) und Software auf aktuellen Patchstand bringen."
            else
                "Technologie-Hinweise reduzieren (Header/Cookie-Namen) und Patchstand " +
                    "laufend überwachen.",
            createdAt = System.currentTimeMillis()
        )
    }

    /** Signatur-Zeilen fürs Exploit-DB-Matching, z. B. «http: WordPress 5.3.2». */
    fun signatures(techFindings: List<TechFinding>): List<String> = techFindings.map { t ->
        "http: ${t.product}" + versionSuffix(t.version)
    }

    // ---------- Auswertung ----------

    /** Inhalt des Meta-Generator-Tags (unterstützt beide Attribut-Reihenfolgen). */
    private fun generatorContent(body: String): String? {
        for (tag in META_TAG.findAll(body)) {
            val name = attr(tag.value, "name") ?: continue
            if (!name.equals("generator", ignoreCase = true)) continue
            return attr(tag.value, "content")?.takeIf { it.isNotBlank() }
        }
        return null
    }

    /** Produkt + Version aus Generator-Inhalt (z. B. «WordPress 5.3.2» → WordPress/5.3.2). */
    private fun generatorProduct(content: String): Pair<String, String>? {
        for (product in GENERATOR_PRODUCTS) {
            if (content.startsWith(product, ignoreCase = true)) {
                return product to extractVersion(content.substring(product.length))
            }
        }
        return null
    }

    /** Cookie-Name aus einem rohen Set-Cookie-Header (Wert wird ignoriert). */
    private fun cookieName(raw: String): String =
        raw.substringBefore(';').substringBefore('=').trim()

    /** Produkt aus Cookie-Name (nur Produkt, keine Version). */
    private fun cookieProduct(name: String): String? {
        val n = name.lowercase()
        return when {
            n.startsWith("wp-settings") -> "WordPress"
            n == "phpsessid" -> "PHP"
            n == "jsessionid" -> "Java"
            n == "laravel_session" -> "Laravel"
            n == "csrftoken" -> "Django"
            else -> null
        }
    }

    /** Produkt + Version aus X-Powered-By (z. B. «PHP/7.1.33» → PHP/7.1.33). */
    private fun poweredProduct(value: String): Pair<String, String> {
        val v = value.trim()
        return if (v.contains('/')) {
            v.substringBefore('/').trim() to v.substringAfter('/').substringBefore(' ').trim()
        } else {
            v to ""
        }
    }

    /** Version aus einem Text: bevorzugt mehrteilige (5.3.2), sonst einzelne Zahl. */
    private fun extractVersion(text: String): String =
        MULTI_PART_VERSION.find(text)?.value ?: SINGLE_NUMBER.find(text)?.value ?: ""

    private fun attr(tag: String, name: String): String? =
        Regex("""\b${Regex.escape(name)}\s*=\s*(["'])(.*?)\1""", RegexOption.IGNORE_CASE)
            .find(tag)?.groupValues?.get(2)

    private fun versionSuffix(version: String): String =
        if (version.isBlank()) "" else " $version"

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
            conn.setRequestProperty("User-Agent", "TRpriv-CMS-Fingerprint/1.0 (authorized engagement)")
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
                    "set-cookie" -> setCookies += values
                    else -> headers[key.lowercase()] = values.first()
                }
            }
            Resp(status, body.take(50_000), headers, setCookies)
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    private data class VersionProbe(
        val path: String,
        val product: String,
        val pattern: Regex
    )

    companion object {
        private const val HEADER_X_POWERED_BY = "x-powered-by"

        /** Generatoren mit bekanntem Produktnamen (Präfix-Match, case-insensitive). */
        private val GENERATOR_PRODUCTS = listOf("WordPress", "Joomla", "Drupal", "TYPO3")

        /** GET-only-Versionssonden (bewusst nicht in der DirectoryProbe-Wortliste). */
        private val PROBES = listOf(
            // WordPress-Readme: Produkt-Verankerung gegen False Positives («Version 2.0»
            // allein gehört beliebigen Projekten – erst WordPress + Versionszeile zählt)
            VersionProbe(
                "readme.html", "WordPress",
                Regex("""(?s)WordPress.{0,200}?Version\s+(\d+(?:\.\d+){1,3})""", RegexOption.IGNORE_CASE)
            ),
            // Joomla-Manifest mit <version>-Tag
            VersionProbe(
                "administrator/manifest.xml", "Joomla",
                Regex("""<version>\s*([^<]+?)\s*</version>""", RegexOption.IGNORE_CASE)
            ),
            // Drupal-Changelog mit Zeile «Drupal 9.4.1, …»
            VersionProbe(
                "CHANGELOG.txt", "Drupal",
                Regex("""Drupal\s+(\d+(?:\.\d+){1,3})""", RegexOption.IGNORE_CASE)
            )
        )

        private val META_TAG = Regex("""<meta\b[^>]*>""", RegexOption.IGNORE_CASE)
        private val MULTI_PART_VERSION = Regex("""\d+(?:\.\d+){1,3}""")
        private val SINGLE_NUMBER = Regex("""\d+""")
    }
}
