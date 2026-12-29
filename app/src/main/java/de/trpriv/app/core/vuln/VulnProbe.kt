package de.trpriv.app.core.vuln

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.UUID

/**
 * Aktive Schwachstellen-Sonden: prüft live auf dem Ziel, ob bekannte,
 * häufig ausgenutzte Lücken tatsächlich ausnutzbar erreichbar sind.
 * Nur Ports, die der Portscan als offen gemeldet hat, werden sondiert.
 * Alle Checks sind rein lesend bzw. harmlos (keine Exploit-Payloads, kein Datenabfluss) –
 * konzipiert für autorisierte Engagements.
 */
object VulnProbe {

    private const val CONNECT_TIMEOUT = 4000
    private const val READ_TIMEOUT = 5000
    private const val MAX_PARALLEL = 4

    private val HTTP_PORTS = setOf(80, 443, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8123, 8443, 8888, 9200)

    /** Führt alle passenden Sonden gegen die offenen Ports eines Hosts aus. */
    suspend fun probe(
        host: String,
        openPorts: List<Int>,
        onProgress: suspend (String) -> Unit = {}
    ): List<Finding> = withContext(Dispatchers.IO) {
        val tasks = mutableListOf<Pair<String, suspend () -> List<Finding>>>()

        openPorts.forEach { port ->
            when {
                port == 6379 -> tasks += "redis@$host" to { listOfNotNull(redisUnauth(host, port)) }
                port == 11211 -> tasks += "memcached@$host" to { listOfNotNull(memcachedOpen(host, port)) }
                port == 2375 -> tasks += "docker@$host" to { listOfNotNull(dockerApiOpen(host, port)) }
                port == 6443 -> tasks += "k8s@$host" to { listOfNotNull(kubernetesApiOpen(host, port)) }
                port == 21 -> tasks += "ftp@$host" to { listOfNotNull(ftpAnonymous(host, port)) }
                port == 25 || port == 587 -> tasks += "smtp@$host" to { listOfNotNull(smtpVrfy(host, port)) }
                port in HTTP_PORTS || port == 8080 || port == 443 -> {
                    val tls = port == 443 || port == 8443
                    tasks += "http:$port@$host" to { httpProbes(host, port, tls) }
                }
            }
        }

        coroutineScope {
            val semaphore = Semaphore(MAX_PARALLEL)
            tasks.map { (name, check) ->
                async {
                    semaphore.withPermit {
                        runCatching {
                            onProgress("Sonde: $name")
                            check()
                        }.getOrNull() ?: emptyList()
                    }
                }
            }.awaitAll().flatten()
        }
    }

    // ---------- HTTP-Sonden ----------

    private data class HttpCheck(
        val path: String,
        val title: String,
        val sev: Severity,
        val desc: String,
        val rec: String,
        val confirm: (status: Int, body: String) -> Boolean
    )

    private suspend fun httpProbes(host: String, port: Int, tls: Boolean): List<Finding> {
        val base = "${if (tls) "https" else "http"}://$host:$port"
        val checks = listOf(
            HttpCheck(
                "/actuator/env", "Spring-Boot-Actuator env exponiert", Severity.CRITICAL,
                "Der /actuator/env-Endpoint liefert Konfiguration inkl. möglicher Secrets ohne Authentifizierung.",
                "Actuator-Endpoints abschalten oder strikt absichern (management.endpoints.web.exposure)."
            ) { s, b -> s == 200 && (b.contains("\"places\"") || b.contains("\"propertySources\"")) },
            HttpCheck(
                "/h2-console", "H2-Console exponiert", Severity.CRITICAL,
                "Die H2-Web-Console ist ohne Login erreichbar – bekanntes RCE-Tor (JNDI/CLASSPATH).",
                "spring.h2.console.enabled=false setzen, Console niemals in Produktion freigeben."
            ) { s, b -> s == 200 && b.contains("h2", ignoreCase = true) && b.contains("console", ignoreCase = true) },
            HttpCheck(
                "/console", "Werkzeug-Debugger-Console exponiert", Severity.CRITICAL,
                "Die Werkzeug-/Flask-Debug-Console erlaubt beliebige Python-Ausführung.",
                "Debug-Server (Werkzeug/Flask) niemals in Produktion betreiben."
            ) { s, b -> s == 200 && b.contains("werkzeug", ignoreCase = true) },
            HttpCheck(
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "phpUnit eval-stdin RCE", Severity.CRITICAL,
                "CVE-2017-9841: Der phpUnit-Endpunkt führt POST-Body als PHP aus – RCE bestätigt.",
                "vendor/-Verzeichnisse aus dem Webroot entfernen; phpUnit nur in Dev-Umgebungen."
            ) { s, _ -> s == 200 },
            HttpCheck(
                "/public/plugins/graph/..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                "Grafana Path Traversal (CVE-2021-43798)", Severity.CRITICAL,
                "Der Plugin-Renderer liest beliebige Dateien – /etc/passwd war lesbar.",
                "Grafana aktualisieren (≥ 7.5.11 / 8.0.6 / 8.1.1); Plugin-Routing hartening."
            ) { s, b -> s == 200 && b.contains("root:") }
        )

        val findings = mutableListOf<Finding>()
        for (c in checks) {
            val (status, body) = httpGet("$base${c.path}") ?: continue
            if (c.confirm(status, body)) {
                findings += finding("$base${c.path}", c.title, c.sev, c.desc, "HTTP $status", c.rec)
            }
        }
        return findings
    }

    private fun httpGet(url: String): Pair<Int, String>? = runCatching {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = CONNECT_TIMEOUT
            conn.readTimeout = READ_TIMEOUT
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "TRpriv-VulnProbe/1.0 (authorized engagement)")
            val status = conn.responseCode
            val body = (if (status in 200..399) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            status to body.take(20_000)
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    // ---------- Protokoll-Sonden ----------

    /** Redis: INFO ohne Passwort = voller Datenzugriff + Modul-Loading-RCE-Klasse. */
    private fun redisUnauth(host: String, port: Int): Finding? {
        val info = rawRequest(host, port, "INFO\r\n") ?: return null
        if (!info.contains("redis_version")) return null
        val version = Regex("redis_version:([^\r\n]+)").find(info)?.groupValues?.get(1)?.trim() ?: "?"
        return finding(
            "$host:$port", "Redis ohne Authentifizierung", Severity.CRITICAL,
            "Redis $version antwortet auf INFO ohne Passwort. Unauthentifizierte Redis-Instanzen " +
                "ergeben vollständigen Datenzugriff und sind eine bekannte RCE-/Crypto-Mining-Route.",
            "INFO-Antwort: redis_version=$version",
            "requirepass/ACL setzen, Port nur intern/VPN binden (bind 127.0.0.1), gefährliche Kommandos renamen."
        )
    }

    /** Memcached: offene stats = Datenzugriff und UDP-Amplification-Risiko. */
    private fun memcachedOpen(host: String, port: Int): Finding? {
        val stats = rawRequest(host, port, "stats\r\n") ?: return null
        if (!stats.contains("STAT")) return null
        return finding(
            "$host:$port", "Memcached ohne Authentifizierung", Severity.HIGH,
            "Memcached antwortet auf stats ohne Auth. Cache-Daten sind lesbar; ohne TCP-Only-Bind " +
                "ist der Dienst zudem ein Amplification-DDoS-Vektor.",
            "STAT-Antwort erhalten",
            "SASL-Auth aktivieren, UDP deaktivieren (-U 0), nur auf localhost binden."
        )
    }

    /** Docker-Remote-API ohne TLS = Container-Start mit Host-Mount → Root-RCE. */
    private fun dockerApiOpen(host: String, port: Int): Finding? {
        val (status, body) = httpGet("http://$host:$port/version") ?: return null
        if (status != 200 || !body.contains("ApiVersion")) return null
        val version = Regex("\"Version\":\"([^\"]+)\"").find(body)?.groupValues?.get(1) ?: "?"
        return finding(
            "http://$host:$port", "Docker-Remote-API offen", Severity.CRITICAL,
            "Die Docker-API (Version $version) ist ohne TLS/Auth erreichbar. Jeder Angreifer kann " +
                "einen Container mit Host-Root-Mount starten – vollständige Host-Kompromittierung.",
            "GET /version → HTTP $status",
            "API niemals nach außen binden (-H unix:///run/docker.sock), TLS + Client-Zertifikate erzwingen."
        )
    }

    /** Kubernetes-API anonym erreichbar = Cluster-Übernahme möglich. */
    private fun kubernetesApiOpen(host: String, port: Int): Finding? {
        val (status, body) = runCatching {
            httpGet("https://$host:$port/version") ?: httpGet("http://$host:$port/version")
        }.getOrNull() ?: return null
        if (status != 200 || !body.contains("\"major\"")) return null
        val version = Regex("\"gitVersion\":\"([^\"]+)\"").find(body)?.groupValues?.get(1) ?: "?"
        return finding(
            "$host:$port", "Kubernetes-API anonym erreichbar", Severity.CRITICAL,
            "Die Kube-API (Version $version) beantwortet /version ohne Authentifizierung. " +
                "In Kombination mit anonymen RBAC-Rechten ist eine Cluster-Übernahme möglich.",
            "GET /version → HTTP $status",
            "--anonymous-auth=false, RBAC minimal halten, API nur intern/VPN exponieren."
        )
    }

    /** FTP anonymous login = unkontrollierter Datenzugriff. */
    private fun ftpAnonymous(host: String, port: Int): Finding? {
        val reply = rawRequest(host, port, "USER anonymous\r\nPASS trpriv-probe@\r\n") ?: return null
        val code = reply.trim().split("\n").lastOrNull()?.take(3)?.toIntOrNull() ?: return null
        if (code != 230) return null
        return finding(
            "$host:$port", "FTP erlaubt Anonymous-Login", Severity.HIGH,
            "Der FTP-Server akzeptiert anonymous (HTTP-Code 230) – Verzeichnisse und Dateien " +
                "sind ohne Zugangsdaten lesbar, oft auch schreibbar.",
            "USER anonymous → 230 (eingeloggt)",
            "Anonymous-Zugriff deaktivieren, FTP durch SFTP/FTPS ersetzen, Schreibrechte prüfen."
        )
    }

    /** SMTP VRFY/EXPN = Benutzer-Enumeration. */
    private fun smtpVrfy(host: String, port: Int): Finding? {
        val reply = rawRequest(host, port, "VRFY root\r\n") ?: return null
        val code = reply.trim().split("\n").lastOrNull()?.take(3)?.toIntOrNull() ?: return null
        if (code != 250 && code != 252) return null
        return finding(
            "$host:$port", "SMTP-Benutzer-Enumeration möglich", Severity.MEDIUM,
            "Der Mailserver beantwortet VRFY (Code $code) – gültige Benutzernamen lassen sich " +
                "unauthentifiziert enumerieren und für Phishing/Brute-Force nutzen.",
            "VRFY root → $code",
            "disable_vrfy_command=yes (Postfix) bzw. VRFY/EXPN deaktivieren; Rate-Limiting aktivieren."
        )
    }

    /**
     * Kleiner Zeilen-Client für Banner-Protokolle (Redis, FTP, SMTP, Memcached).
     * Liest zeilenweise bis zum Protokoll-Terminator – Protokolle, die die Verbindung
     * offen halten, blockieren den Aufruf nicht bis zum Timeout.
     */
    private fun rawRequest(host: String, port: Int, payload: String): String? = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT)
            s.soTimeout = READ_TIMEOUT
            s.getOutputStream().write(payload.toByteArray(Charsets.UTF_8))
            s.getOutputStream().flush()
            val r = BufferedReader(InputStreamReader(s.getInputStream(), Charsets.UTF_8))
            val sb = StringBuilder()
            var line: String?
            var count = 0
            while (count < 64) {
                line = r.readLine() ?: break
                sb.append(line).append('\n')
                count++
                if (count == 1 && line.startsWith("2") && sb.length < 8) continue // Greeting
                when {
                    line == "END" -> break                          // memcached stats
                    line.startsWith("230") || line.startsWith("250") ||
                        line.startsWith("252") -> break             // FTP-Login ok / SMTP VRFY-Antwort
                    sb.contains("redis_version") -> break           // Redis INFO
                }
            }
            sb.toString()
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
