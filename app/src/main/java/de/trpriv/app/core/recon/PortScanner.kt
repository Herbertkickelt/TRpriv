package de.trpriv.app.core.recon

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue

/** TCP-Connect-Scan mit Coroutines, ohne externe Abhängigkeiten. */
object PortScanner {

    val SERVICE_MAP: Map<Int, String> = mapOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp",
        53 to "dns", 80 to "http", 110 to "pop3", 111 to "rpcbind",
        135 to "msrpc", 139 to "netbios-ssn", 143 to "imap", 443 to "https",
        445 to "microsoft-ds", 465 to "smtps", 587 to "submission",
        993 to "imaps", 995 to "pop3s", 1433 to "ms-sql-s", 1521 to "oracle",
        2049 to "nfs", 2375 to "docker", 2376 to "docker-tls", 3306 to "mysql",
        3389 to "ms-wbt-server", 5432 to "postgresql", 5601 to "kibana",
        5900 to "vnc", 5984 to "couchdb", 6379 to "redis", 6443 to "kubernetes-api",
        8080 to "http-proxy", 8443 to "https-alt", 8888 to "http-alt",
        9200 to "elasticsearch", 11211 to "memcached", 27017 to "mongodb"
    )

    fun service(port: Int): String = SERVICE_MAP[port] ?: "unknown"

    /** "80,443,1-1024" -> sortierte, deduplizierte Portliste (max. [maxPorts]). */
    fun parsePorts(spec: String, maxPorts: Int = 2048): List<Int> {
        val ports = sortedSetOf<Int>()
        spec.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { part ->
            val range = Regex("^(\\d{1,5})-(\\d{1,5})$").find(part)
            if (range != null) {
                val a = range.groupValues[1].toInt()
                val b = range.groupValues[2].toInt()
                (minOf(a, b)..maxOf(a, b)).forEach { if (it in 1..65535) ports.add(it) }
            } else {
                part.toIntOrNull()?.let { if (it in 1..65535) ports.add(it) }
            }
        }
        return ports.toList().take(maxPorts)
    }

    suspend fun scan(
        host: String,
        ports: List<Int>,
        timeoutMs: Int = 900,
        concurrency: Int = 48,
        onPortFound: suspend (Int) -> Unit = {}
    ): List<Int> = coroutineScope {
        val open = ConcurrentLinkedQueue<Int>()
        val semaphore = Semaphore(concurrency)
        ports.map { port ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    if (isPortOpen(host, port, timeoutMs)) {
                        open.add(port)
                        onPortFound(port)
                    }
                }
            }
        }.awaitAll()
        open.sorted()
    }

    private fun isPortOpen(host: String, port: Int, timeoutMs: Int): Boolean =
        runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), timeoutMs)
                true
            }
        }.getOrDefault(false)
}
