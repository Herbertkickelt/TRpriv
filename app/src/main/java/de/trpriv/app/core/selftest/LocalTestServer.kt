package de.trpriv.app.core.selftest

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder

/**
 * Absichtlich verwundbarer HTTP-Testserver für 127.0.0.1 (Selbsttest).
 * Dient ausschließlich dazu, die eigenen Detektoren (Recon, Vuln-Sonden,
 * Web-Sonden, SQLi-Heuristik, XSS-Reflexion, CORS-/Cookie-Audit,
 * CMS-/Tech-Fingerprint, Exploit-Matching) am eigenen Gerät zu verifizieren.
 * Bindet sich bewusst nur an localhost – keine externe Erreichbarkeit.
 */
object LocalTestServer {

    const val PORT = 8123
    private const val FALLBACK_PORT = 0 // vom System vergeben

    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var acceptThread: Thread? = null

    val isRunning: Boolean get() = serverSocket != null
    val boundPort: Int get() = serverSocket?.localPort ?: 0

    /** Startet den Server; Rückgabe ist der tatsächlich gebundene Port. */
    @Synchronized
    fun start(): Int {
        if (serverSocket != null) return boundPort
        val ss = runCatching { ServerSocket(PORT, 50, java.net.InetAddress.getByName("127.0.0.1")) }
            .getOrElse { runCatching { ServerSocket(FALLBACK_PORT, 50, java.net.InetAddress.getByName("127.0.0.1")) }
                .getOrElse { return 0 } }
        serverSocket = ss
        acceptThread = Thread {
            while (serverSocket === ss) {
                runCatching {
                    val client = ss.accept()
                    handle(client)
                }.onFailure {
                    if (serverSocket !== ss) return@Thread
                }
            }
        }.apply { isDaemon = true; start() }
        return ss.localPort
    }

    @Synchronized
    fun stop() {
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptThread = null
    }

    private fun handle(socket: Socket) {
        Thread {
            socket.use { s ->
                runCatching {
                    s.soTimeout = 5000
                    val reader = BufferedReader(InputStreamReader(s.getInputStream()))
                    val requestLine = reader.readLine() ?: return@runCatching
                    val parts = requestLine.split(" ")
                    if (parts.size < 2) return@runCatching
                    val method = parts[0]
                    val rawPath = parts[1]
                    // Header konsumieren
                    while (reader.readLine()?.isNotBlank() == true) { /* skip */ }

                    val path = rawPath.substringBefore('?')
                    val query = rawPath.substringAfter('?', "")
                    val r = route(method, path, query)
                    respond(s, r)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    /** Antwort einer Route: Status, Content-Type, Body und zusätzliche Header (z. B. CORS/Set-Cookie). */
    private data class Response(
        val status: Int,
        val contentType: String,
        val body: String,
        val extraHeaders: List<String> = emptyList()
    )

    private fun route(method: String, path: String, query: String): Response {
        // Standard-Header: „verwundbare“ alte Software → Banner-Matching (CVE-2021-41773, Heartbleed)
        return when {
            // SQLi-Sonde: reflektiert mit MySQL-Fehlermarker, wenn der id-Parameter Quotes enthält
            // (auch URL-encodet als %27/%22 – der Detektor encodet seine Payloads)
            path == "/" && query.contains("id=") -> {
                val decodedQuery = runCatching { URLDecoder.decode(query, "UTF-8") }.getOrDefault(query)
                if (decodedQuery.contains("'") || decodedQuery.contains("\"") ||
                    decodedQuery.contains("SLEEP")
                ) {
                    Response(200, "text/html",
                        "<html><body>Warning: you have an error in your sql syntax; check the manual " +
                            "near '${query.replace('&', ' ')}' at line 1</body></html>")
                } else {
                    Response(200, "text/html", "<html><body>Item 1</body></html>")
                }
            }
            // XSS-Sonde: reflektiert den q-Parameter ungefiltert (Text-Kontext, MEDIUM)
            path == "/" && queryParams(query).containsKey("q") ->
                Response(200, "text/html", "<html><body>Suche: ${queryParams(query)["q"] ?: ""}</body></html>")
            // SQLi-Sonde (numerisch boolesbasiert): n=1 und «n=1 AND 1=1» → identische Seite,
            // «n=1 AND 1=2» → abweichende Seite (String-Payloads landen beide im Else-Zweig)
            path == "/" && queryParams(query).containsKey("n") -> {
                val v = queryParams(query)["n"] ?: ""
                val body = if (v == "1" || v.endsWith(" AND 1=1")) "Item 1" else "Item leer"
                Response(200, "text/html", "<html><body>$body</body></html>")
            }
            // XSS-Sonde (encoded): reflektiert den e-Parameter HTML-encoded → kein Finding
            path == "/" && queryParams(query).containsKey("e") -> {
                val enc = (queryParams(query)["e"] ?: "")
                    .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                Response(200, "text/html", "<html><body>Suche: $enc</body></html>")
            }
            path == "/" || path.isEmpty() ->
                Response(200, "text/html",
                    "<html><head><title>TRpriv Selbsttest</title>" +
                        "<meta name=\"generator\" content=\"WordPress 5.3.2\"></head><body>" +
                        "<h1>TRpriv Local Test Target</h1>" +
                        "<p>?id=1 SQLi, ?q=x XSS, ?e=x XSS (encoded)</p>" +
                        "<p>CMS-Fingerprint: WordPress 5.3.2 (Meta-Generator), PHP/7.1.33 " +
                        "(X-Powered-By), PHPSESSID-Cookie · Versionssonden: readme.html, " +
                        "administrator/manifest.xml, CHANGELOG.txt</p></body></html>",
                    listOf(
                        "X-Powered-By: PHP/7.1.33",
                        "Set-Cookie: PHPSESSID=abc123; Path=/"
                    ))
            // CORS/Cookie-Sonde: reflektiert die Proben-Origin und setzt ein Cookie ohne Härtungs-Flags
            path == "/api/data" ->
                Response(200, "application/json",
                    """{"data":[1,2,3],"note":"selftest"}""",
                    listOf(
                        "Access-Control-Allow-Origin: https://trpriv-probe.example",
                        "Access-Control-Allow-Credentials: true",
                        "Set-Cookie: sid=secret123; Path=/"
                    ))
            // CORS-Sonde: Wildcard-ACAO mit Credentials (→ Eskalation auf HIGH) + zwei Cookies
            path == "/api/open" ->
                Response(200, "application/json",
                    """{"open":true}""",
                    listOf(
                        "Access-Control-Allow-Origin: *",
                        "Access-Control-Allow-Credentials: true",
                        "Set-Cookie: sid=opensesame; Path=/",
                        "Set-Cookie: theme=dark; Path=/"
                    ))
            // CORS-Sonde: ACAO «null» (Sandbox-Iframe-Angriffsfläche)
            path == "/api/null" ->
                Response(200, "application/json",
                    """{"null":true}""",
                    listOf("Access-Control-Allow-Origin: null"))
            path == "/.env" ->
                Response(200, "text/plain", "DB_PASSWORD=supersecret\nAPI_KEY=trpriv-selftest\nDEBUG=true\n")
            path == "/actuator/env" ->
                Response(200, "application/json",
                    """{"propertySources":[{"name":"selftest"}],"activeProfiles":["default"]}""")
            path == "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php" ->
                Response(200, "text/html", "<?php echo 'selftest-phpunit-endpoint'; ?>")
            path == "/console" ->
                Response(200, "text/html",
                    "<html><head><title>Werkzeug Debugger</title></head><body>Werkzeug Console selftest</body></html>")
            path == "/backup.zip" || path == "/wp-login.php" ->
                Response(200, "text/plain", "selftest")
            // CMS-Fingerprint-Sonde: WordPress-Versionszeile in readme.html
            path == "/readme.html" ->
                Response(200, "text/html",
                    "<html><head><title>WordPress</title></head><body>" +
                        "<h1>WordPress</h1><p>Version 5.3.2</p>" +
                        "<p>Selbsttest-Platzhalter-Readme</p></body></html>")
            // CMS-Fingerprint-Sonde: Joomla-Manifest mit <version>-Tag
            path == "/administrator/manifest.xml" ->
                Response(200, "application/xml",
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                        "<extension type=\"component\" method=\"upgrade\">" +
                        "<name>com_cpanel</name><version>4.2.9</version>" +
                        "<description>Selbsttest</description></extension>")
            // CMS-Fingerprint-Sonde: Drupal-Versionszeile im Changelog
            path == "/CHANGELOG.txt" ->
                Response(200, "text/plain",
                    "Drupal 9.4.1, 2022-08-03\n- Selbsttest: Drupal-Changelog-Platzhalter\n")
            // Soft-404-Nicht-Treffer (unterschiedliche Länge, ohne 404-Marker)
            else -> Response(404, "text/plain", "no such path on the selftest target ($path)")
        }
    }

    /** Parst „a=1&b=2“ (Werte URL-decoded) – für die q-Reflexions-Sonde. */
    private fun queryParams(query: String): Map<String, String> = query.split('&')
        .filter { it.contains('=') }
        .associate {
            val k = it.substringBefore('=').trim()
            val v = it.substringAfter('=')
            k to runCatching { URLDecoder.decode(v, "UTF-8") }.getOrDefault(v)
        }

    private fun respond(socket: Socket, r: Response) {
        val bytes = r.body.toByteArray(Charsets.UTF_8)
        val reason = when (r.status) { 200 -> "OK"; else -> "Not Found" }
        val out = socket.getOutputStream()
        val head = StringBuilder()
            .append("HTTP/1.1 ${r.status} $reason\r\n")
            .append("Content-Type: ${r.contentType}; charset=utf-8\r\n")
            .append("Server: Apache/2.4.49 (Unix) OpenSSL/1.0.1e\r\n")
        r.extraHeaders.forEach { head.append(it).append("\r\n") }
        head.append("Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n")
        out.write(head.toString().toByteArray())
        out.write(bytes)
        out.flush()
    }
}
