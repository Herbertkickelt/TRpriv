package de.trpriv.app.core.recon

import de.trpriv.app.data.HttpInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/** HTTP-Fingerprint: Status, Server-Header, Titel, Security-Header. */
object HttpFingerprinter {

    private const val TIMEOUT_MS = 5000
    private const val MAX_BODY_CHARS = 100_000

    suspend fun fingerprint(host: String, port: Int, tls: Boolean): HttpInfo? =
        withContext(Dispatchers.IO) {
            val url = "${if (tls) "https" else "http"}://$host:$port/"
            runCatching {
                val conn = URL(url).openConnection() as HttpURLConnection
                try {
                    conn.connectTimeout = TIMEOUT_MS
                    conn.readTimeout = TIMEOUT_MS
                    conn.instanceFollowRedirects = false
                    conn.setRequestProperty("User-Agent", "TRpriv-Recon/0.1 (authorized engagement)")
                    val status = conn.responseCode
                    val headers = mutableMapOf<String, String>()
                    for ((k, v) in conn.headerFields) {
                        if (k != null && v.isNotEmpty()) headers[k] = v.joinToString(", ")
                    }
                    val body = readBody(conn, status)
                    val title = Regex("<title[^>]*>(.*?)</title>", RegexOption.IGNORE_CASE)
                        .find(body)?.groupValues?.get(1)?.trim()?.take(200).orEmpty()
                    HttpInfo(
                        url = url,
                        status = status,
                        server = headers["Server"].orEmpty(),
                        title = title,
                        headers = headers
                    )
                } finally {
                    conn.disconnect()
                }
            }.getOrNull()
        }

    private fun readBody(conn: HttpURLConnection, status: Int): String = runCatching {
        if (status !in 200..399) return@runCatching ""
        val stream = conn.inputStream ?: return@runCatching ""
        stream.bufferedReader(Charsets.UTF_8).use { r ->
            val buf = CharArray(MAX_BODY_CHARS)
            val n = r.read(buf)
            if (n > 0) String(buf, 0, n) else ""
        }
    }.getOrDefault("")
}
