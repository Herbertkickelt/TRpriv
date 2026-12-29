package de.trpriv.app.core.selftest

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket

/**
 * Absichtlich verwundbarer HTTP-Testserver für 127.0.0.1 (Selbsttest).
 * Dient ausschließlich dazu, die eigenen Detektoren (Recon, Vuln-Sonden,
 * Web-Sonden, SQLi-Heuristik, Exploit-Matching) am eigenen Gerät zu verifizieren.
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
                    val (status, contentType, body) = route(method, path, query)
                    respond(s, status, contentType, body)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun route(method: String, path: String, query: String): Triple<Int, String, String> {
        // Standard-Header: „verwundbare“ alte Software → Banner-Matching (CVE-2021-41773, Heartbleed)
        return when {
            // SQLi-Sonde: reflektiert mit MySQL-Fehlermarker, wenn der id-ParameterQuotes enthält
            path == "/" && query.contains("id=") ->
                if (query.contains("'") || query.contains("\"") || query.contains("SLEEP")) {
                    Triple(200, "text/html",
                        "<html><body>Warning: you have an error in your sql syntax; check the manual " +
                            "near '${query.replace('&', ' ')}' at line 1</body></html>")
                } else {
                    Triple(200, "text/html", "<html><body>Item 1</body></html>")
                }
            path == "/" || path.isEmpty() ->
                Triple(200, "text/html",
                    "<html><head><title>TRpriv Selbsttest</title></head><body>" +
                        "<h1>TRpriv Local Test Target</h1><p>?id=1 für SQLi-Sonde</p></body></html>")
            path == "/.env" ->
                Triple(200, "text/plain", "DB_PASSWORD=supersecret\nAPI_KEY=trpriv-selftest\nDEBUG=true\n")
            path == "/actuator/env" ->
                Triple(200, "application/json",
                    """{"propertySources":[{"name":"selftest"}],"activeProfiles":["default"]}""")
            path == "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php" ->
                Triple(200, "text/html", "<?php echo 'selftest-phpunit-endpoint'; ?>")
            path == "/console" ->
                Triple(200, "text/html",
                    "<html><head><title>Werkzeug Debugger</title></head><body>Werkzeug Console selftest</body></html>")
            path == "/backup.zip" || path == "/wp-login.php" ->
                Triple(200, "text/plain", "selftest")
            // Soft-404-Nicht-Treffer (unterschiedliche Länge, ohne 404-Marker)
            else -> Triple(404, "text/plain", "no such path on the selftest target ($path)")
        }
    }

    private fun respond(socket: Socket, status: Int, contentType: String, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val reason = when (status) { 200 -> "OK"; else -> "Not Found" }
        val out = socket.getOutputStream()
        out.write(
            ("HTTP/1.1 $status $reason\r\n" +
                "Content-Type: $contentType; charset=utf-8\r\n" +
                "Server: Apache/2.4.49 (Unix) OpenSSL/1.0.1e\r\n" +
                "Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n").toByteArray()
        )
        out.write(bytes)
        out.flush()
    }
}
