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

    /**
     * Top-Ports für Ziele ohne Portangabe: die wichtigsten/wahrscheinlichsten TCP-Ports
     * (Web, Fernzugriff, Datenbanken, Dev-Server, Verzeichnis-/Infrastruktur-Dienste).
     */
    val TOP_PORTS: List<Int> = listOf(
        20, 21, 22, 23, 25, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144,
        179, 389, 427, 443, 444, 445, 464, 465, 502, 512, 513, 514, 515, 543, 544, 548, 554,
        587, 631, 636, 646, 873, 990, 993, 995, 1080, 1099, 1433, 1434, 1521, 1616, 1723,
        1883, 2049, 2069, 2121, 2181, 2375, 2376, 2379, 2380, 2425, 2601, 3000, 3001, 3128,
        3260, 3268, 3269, 3306, 3389, 3690, 4444, 4567, 4700, 5000, 5001, 5002, 5060, 5061,
        5222, 5223, 5357, 5432, 5439, 5480, 5555, 5560, 5601, 5631, 5672, 5666, 5800, 5900,
        5901, 5902, 5984, 5985, 5986, 6000, 6379, 6443, 6653, 6666, 6667, 7000, 7001, 7002,
        7077, 7180, 7181, 7443, 7676, 7777, 8000, 8001, 8008, 8009, 8010, 8020, 8025, 8030,
        8050, 8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090, 8091, 8123, 8161, 8181, 8222,
        8282, 8333, 8383, 8443, 8500, 8545, 8642, 8649, 8686, 8761, 8786, 8800, 8834, 8838,
        8843, 8844, 8899, 8888, 9000, 9001, 9002, 9042, 9043, 9080, 9090, 9091, 9100, 9200,
        9250, 9300, 9418, 9443, 9500, 9600, 9800, 9999, 10000, 10001, 10050, 10051, 10250,
        11211, 11214, 11215, 12000, 12345, 15672, 17000, 18080, 18081, 20000, 23023, 25565,
        27017, 27018, 27019, 28017, 32768, 32769, 33060, 35000, 49152, 49153, 50000, 50030,
        50060, 50070, 50075, 50090, 61616
    )

    /** "80,443,1-1024" -> sortierte, deduplizierte Portliste (max. [maxPorts]);
     *  leere Angabe -> [TOP_PORTS]. */
    fun parsePorts(spec: String, maxPorts: Int = 2048): List<Int> {
        if (spec.isBlank()) return TOP_PORTS.sorted().distinct().take(maxPorts)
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
