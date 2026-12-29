package de.trpriv.app.core.web

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import kotlin.math.abs

/**
 * Verzeichnis-Sonden (GET-only): robots.txt, sitemap.xml und eingebettete
 * Wortliste sensibler Pfade (.git, .env, Backups, Admin-Flächen, Actuator …).
 * Soft-404-Erkennung über Zufalls-Baseline.
 */
object DirectoryProbe {

    private data class ProbeEntry(
        val path: String,
        val sev: Severity,
        val title: String,
        val rec: String
    )

    private val ENTRIES = listOf(
        ProbeEntry(".git/HEAD", Severity.CRITICAL, "Git-Repository offengelegt", "Git-Verzeichnis vom Webserver ausschließen; bei Exposition History rotieren und Secrets wechseln."),
        ProbeEntry(".git/config", Severity.CRITICAL, "Git-Repository offengelegt", "Git-Verzeichnis vom Webserver ausschließen; bei Exposition History rotieren und Secrets wechseln."),
        ProbeEntry(".env", Severity.CRITICAL, "Umgebungsvariablen-Datei erreichbar", "Datei aus dem Webroot entfernen; exponierte Secrets sofort rotieren."),
        ProbeEntry(".env.bak", Severity.CRITICAL, "Umgebungsvariablen-Backup erreichbar", "Backup aus dem Webroot entfernen; exponierte Secrets sofort rotieren."),
        ProbeEntry("id_rsa", Severity.CRITICAL, "Privater SSH-Schlüssel erreichbar", "Schlüssel entfernen und ersetzen; exponierte Schlüssel als kompromittiert behandeln."),
        ProbeEntry("backup.sql", Severity.CRITICAL, "SQL-Backup erreichbar", "Backups aus dem Webroot entfernen und Zugriff protokollieren."),
        ProbeEntry("dump.sql", Severity.CRITICAL, "SQL-Dump erreichbar", "Dumps aus dem Webroot entfernen."),
        ProbeEntry("db.sql", Severity.CRITICAL, "SQL-Datenbank-Datei erreichbar", "Datenbankdateien aus dem Webroot entfernen."),
        ProbeEntry("backup.zip", Severity.CRITICAL, "Backup-Archiv erreichbar", "Backups aus dem Webroot entfernen."),
        ProbeEntry("site.zip", Severity.CRITICAL, "Backup-Archiv erreichbar", "Backups aus dem Webroot entfernen."),
        ProbeEntry("www.zip", Severity.CRITICAL, "Backup-Archiv erreichbar", "Backups aus dem Webroot entfernen."),
        ProbeEntry("wp-config.php.bak", Severity.CRITICAL, "WordPress-Config-Backup erreichbar", "Backup entfernen; DB-Zugangsdaten rotieren."),
        ProbeEntry("actuator/env", Severity.CRITICAL, "Actuator env erreichbar", "Actuator-Endpoints abschalten oder strikt absichern."),
        ProbeEntry("actuator", Severity.HIGH, "Spring-Boot-Actuator erreichbar", "Actuator-Endpoints abschalten oder strikt absichern."),
        ProbeEntry("actuator/health", Severity.HIGH, "Spring-Boot-Actuator erreichbar", "Actuator-Endpoints abschalten oder strikt absichern."),
        ProbeEntry(".htpasswd", Severity.HIGH, "Passwort-Datei .htpasswd erreichbar", "Datei aus dem Webroot entfernen."),
        ProbeEntry("WEB-INF/web.xml", Severity.HIGH, "Deployment-Deskriptor erreichbar", "WEB-INF darf nicht ausgeliefert werden – Server-Konfiguration prüfen."),
        ProbeEntry(".svn/entries", Severity.HIGH, "SVN-Metadaten erreichbar", "SVN-Verzeichnis aus dem Webroot entfernen."),
        ProbeEntry("server-status", Severity.MEDIUM, "Apache server-status erreichbar", "mod_status nur intern/über VPN freigeben."),
        ProbeEntry("phpmyadmin/", Severity.MEDIUM, "phpMyAdmin erreichbar", "Zugriff via IP-Allowlist/VPN beschränken; bei Bedarf entfernen."),
        ProbeEntry("admin/", Severity.MEDIUM, "Admin-Bereich erreichbar", "Interne Bereiche via IP-Allowlist/VPN/SSO beschränken."),
        ProbeEntry("admin/login", Severity.MEDIUM, "Admin-Login erreichbar", "Login absichern (2FA, VPN, Rate-Limit)."),
        ProbeEntry("administrator/", Severity.MEDIUM, "Admin-Bereich erreichbar", "Interne Bereiche via IP-Allowlist/VPN/SSO beschränken."),
        ProbeEntry("wp-admin/", Severity.MEDIUM, "WordPress-Admin erreichbar", "wp-admin via VPN/Allowlist beschränken, 2FA aktivieren."),
        ProbeEntry("wp-login.php", Severity.MEDIUM, "WordPress-Login erreichbar", "Login-Rate-Limit und 2FA aktivieren."),
        ProbeEntry("jenkins/", Severity.MEDIUM, "Jenkins erreichbar", "Jenkins nur intern erreichbar machen, Auth erzwingen."),
        ProbeEntry("solr/", Severity.MEDIUM, "Solr erreichbar", "Solr-Admin nur intern erreichbar machen."),
        ProbeEntry("console/", Severity.MEDIUM, "Framework-Konsole erreichbar", "Dev-/Admin-Konsolen in Produktion deaktivieren."),
        ProbeEntry("debug/", Severity.MEDIUM, "Debug-Endpunkt erreichbar", "Debug-Endpoints in Produktion deaktivieren."),
        ProbeEntry("trace", Severity.MEDIUM, "Trace-Endpunkt erreichbar", "Trace-Endpoints in Produktion deaktivieren."),
        ProbeEntry(".htaccess", Severity.LOW, ".htaccess einsehbar", "Server-Dateien nicht ausliefern."),
        ProbeEntry(".DS_Store", Severity.LOW, ".DS_Store einsehbar", "Datei aus dem Webroot entfernen – verrät Pfade."),
        ProbeEntry(".idea/", Severity.LOW, "IDE-Konfiguration erreichbar", "Projektdateien nicht ausliefern."),
        ProbeEntry("composer.json", Severity.LOW, "composer.json einsehbar", "Abhängigkeitsdateien nicht ausliefern (Versions-Leak)."),
        ProbeEntry("package.json", Severity.LOW, "package.json einsehbar", "Abhängigkeitsdateien nicht ausliefern (Versions-Leak)."),
        ProbeEntry("swagger.json", Severity.LOW, "Swagger-Spezifikation einsehbar", "API-Spezifikation nicht öffentlich ausliefern."),
        ProbeEntry("openapi.json", Severity.LOW, "OpenAPI-Spezifikation einsehbar", "API-Spezifikation nicht öffentlich ausliefern."),
        ProbeEntry("swagger-ui.html", Severity.LOW, "Swagger-UI erreichbar", "API-Dokumentation nur intern verfügbar machen."),
        ProbeEntry("graphql", Severity.LOW, "GraphQL-Endpunkt erreichbar", "Introspection deaktivieren, Zugriff beschränken."),
        ProbeEntry("uploads/", Severity.LOW, "Uploads-Verzeichnis erreichbar", "Listung verhindern, Ausführungsrechte prüfen."),
        ProbeEntry("test/", Severity.LOW, "test-Verzeichnis erreichbar", "Test-Umgebungen nicht öffentlich betreiben."),
        ProbeEntry("old/", Severity.LOW, "old-Verzeichnis erreichbar", "Alte Versionen entfernen."),
        ProbeEntry(".well-known/security.txt", Severity.INFO, "security.txt vorhanden", "Ggf. Kontaktdaten aktualisieren – kein Mangel.")
    )

    private data class Resp(val status: Int, val body: String)

    suspend fun probe(
        baseInput: String,
        onLog: suspend (String) -> Unit
    ): List<Finding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<Finding>()
        var base = baseInput.trim()
        if (!base.startsWith("http")) base = "http://$base"
        if (!base.endsWith("/")) base += "/"
        onLog("Basis: $base")

        // Soft-404-Baseline über Zufallspfad
        val randomPath = "zz-probe-${UUID.randomUUID().toString().take(8)}.html"
        val baseline = fetch(base + randomPath)
        if (baseline == null) {
            onLog("Ziel nicht erreichbar – Sonden abgebrochen.")
            return@withContext findings
        }
        val softLen = baseline.body.length
        onLog("Baseline: HTTP ${baseline.status}, ${softLen} Zeichen")

        // robots.txt
        val robots = fetch(base + "robots.txt")
        if (robots != null && robots.status == 200) {
            val disallows = robots.body.lineSequence()
                .map { it.trim() }
                .filter { it.startsWith("Disallow:", ignoreCase = true) }
                .map { it.substringAfter(':').trim() }
                .toList()
            onLog("robots.txt gefunden: ${disallows.size} Disallow-Einträge")
            disallows.forEach { path ->
                val suspicious = listOf("admin", "backup", "private", "test", "config", "secret", "db", "dump", ".git")
                if (suspicious.any { path.contains(it, ignoreCase = true) }) {
                    findings += finding(
                        base + "robots.txt", "Sensibler Pfad in robots.txt gelistet", Severity.LOW,
                        "«$path» wird per robots.txt ausgeschlossen – verrät Interessenten, " +
                            "dass es existiert.",
                        "Disallow: $path",
                        "Sensible Pfade nicht annoncieren, sondern wirksam schützen."
                    )
                }
            }
        } else {
            onLog("robots.txt nicht vorhanden")
        }

        val sitemap = fetch(base + "sitemap.xml")
        if (sitemap != null && sitemap.status == 200) onLog("sitemap.xml vorhanden")

        // Wortliste parallel (max. 6 gleichzeitig, GET-only)
        val hits = coroutineScope {
            val semaphore = Semaphore(6)
            val jobs = ENTRIES.map { e ->
                async {
                    semaphore.withPermit {
                        val resp = fetch(base + e.path) ?: return@withPermit null
                        if (resp.status == 404) return@withPermit null
                        if (resp.status == 200 && softLen > 0 &&
                            abs(resp.body.length - softLen) < 64 &&
                            resp.body.contains("404", ignoreCase = true)
                        ) return@withPermit null
                        Triple(e, resp, resp.body.contains("Index of /", ignoreCase = true))
                    }
                }
            }
            jobs.awaitAll().filterNotNull()
        }

        onLog("${hits.size} Treffer aus ${ENTRIES.size} Sonden.")
        hits.sortedBy { it.first.path }.forEach { (e, resp, listing) ->
            val url = base + e.path
            when {
                resp.status == 200 -> findings += finding(
                    url, e.title, e.sev,
                    "$url liefert HTTP 200 (${resp.body.length} Zeichen).",
                    "HTTP 200 · ${resp.body.length} Zeichen",
                    e.rec
                )
                resp.status == 401 || resp.status == 403 -> findings += finding(
                    url, e.title + " (geschützt)", Severity.LOW,
                    "$url existiert (HTTP ${resp.status}) – Zugriff ist geschützt.",
                    "HTTP ${resp.status}",
                    "Existenz bestätigt; Zugriff protokollieren und begrenzen."
                )
            }
            if (listing) {
                findings += finding(
                    url, "Verzeichnis-Listing aktiv", Severity.HIGH,
                    "Offenes Directory-Listing unter $url.",
                    "«Index of» im Body",
                    "Autoindex deaktivieren."
                )
            }
        }
        findings
    }

    private fun fetch(url: String): Resp? = runCatching {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 8000
            conn.readTimeout = 8000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "TRpriv-DirProbe/0.3 (authorized engagement)")
            val status = conn.responseCode
            val body = runCatching {
                (if (status in 200..399) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            }.getOrDefault("")
            Resp(status, body.take(20_000))
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    private fun finding(
        target: String, title: String, sev: Severity,
        desc: String, evidence: String, rec: String
    ) = Finding(
        id = UUID.randomUUID().toString(),
        target = target,
        title = title,
        severity = sev,
        description = desc,
        evidence = evidence,
        recommendation = rec,
        createdAt = System.currentTimeMillis()
    )
}
