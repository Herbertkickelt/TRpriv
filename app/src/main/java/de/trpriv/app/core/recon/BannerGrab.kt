package de.trpriv.app.core.recon

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/** Liest das initiale Service-Banner (SSH, FTP, SMTP, …), max. 256 Bytes. */
object BannerGrab {

    suspend fun grab(host: String, port: Int, timeoutMs: Int = 1200): String =
        withContext(Dispatchers.IO) {
            runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), timeoutMs)
                    s.soTimeout = timeoutMs
                    val buf = ByteArray(256)
                    val n = s.getInputStream().read(buf)
                    if (n > 0) {
                        buf.decodeToString(0, n).trim()
                            .replace("\r", "").replace("\n", " ")
                    } else ""
                }
            }.getOrDefault("")
        }
}
