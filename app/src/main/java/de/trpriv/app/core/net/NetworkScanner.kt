package de.trpriv.app.core.net

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue

data class HostEntry(
    val ip: String,
    val hostname: String = "",
    val mac: String = "",
    val openPorts: List<Int> = emptyList(),
    val source: String = ""
)

data class NetInfo(
    val localIp: String,
    val prefix: Int,
    val interfaceName: String,
    val networkCidr: String
)

/** LAN-Discovery: ARP-Cache + Port-Probe im lokalen Subnetz. */
class NetworkScanner {

    fun localNetwork(): NetInfo? {
        val interfaces = runCatching { NetworkInterface.getNetworkInterfaces().toList() }
            .getOrDefault(emptyList())
        for (ni in interfaces) {
            val skip = runCatching { !ni.isUp || ni.isLoopback || ni.isVirtual }
                .getOrDefault(true)
            if (skip) continue
            val addresses = runCatching { ni.inetAddresses.toList() }.getOrDefault(emptyList())
            for (addr in addresses) {
                if (addr is Inet4Address && addr.isSiteLocalAddress) {
                    val ip = addr.hostAddress ?: continue
                    val prefix = ni.interfaceAddresses
                        .firstOrNull { it.address == addr }?.networkPrefixLength?.toInt() ?: 24
                    return NetInfo(ip, prefix, ni.name ?: "", "$ip/$prefix")
                }
            }
        }
        return null
    }

    suspend fun scan(
        info: NetInfo,
        onHost: suspend (HostEntry) -> Unit
    ): List<HostEntry> = coroutineScope {
        val found = ConcurrentLinkedQueue<HostEntry>()
        val arp = readArp()
        val probePorts = listOf(22, 80, 443, 445, 5555, 8080)
        val semaphore = Semaphore(64)

        hostRange(info).map { ip ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    val open = probePorts.filter { isPortOpen(ip, it, 400) }
                    if (open.isNotEmpty()) {
                        val e = HostEntry(
                            ip = ip, hostname = resolveName(ip), mac = arp[ip] ?: "",
                            openPorts = open, source = "Port-Sonde"
                        )
                        found.add(e)
                        onHost(e)
                    } else if (arp.containsKey(ip)) {
                        val e = HostEntry(
                            ip = ip, hostname = resolveName(ip), mac = arp[ip] ?: "",
                            openPorts = emptyList(), source = "ARP"
                        )
                        found.add(e)
                        onHost(e)
                    }
                }
            }
        }.awaitAll()

        found.toList().sortedWith(
            compareBy(
                { it.ip.split('.').getOrNull(0)?.toIntOrNull() ?: 0 },
                { it.ip.split('.').getOrNull(1)?.toIntOrNull() ?: 0 },
                { it.ip.split('.').getOrNull(2)?.toIntOrNull() ?: 0 },
                { it.ip.split('.').getOrNull(3)?.toIntOrNull() ?: 0 }
            )
        )
    }

    private fun hostRange(info: NetInfo): List<String> {
        val oct = info.localIp.split('.').mapNotNull { it.toIntOrNull() }
        if (oct.size != 4) return listOf(info.localIp)
        val prefix = if (info.prefix >= 24) info.prefix else 24
        val size = 1 shl (32 - prefix)
        val mask = -size
        val net = ((oct[0] shl 24) or (oct[1] shl 16) or (oct[2] shl 8) or oct[3]) and mask
        return (1 until size - 1).map { i -> formatIp(net + i) }
    }

    private fun formatIp(ip: Int): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    private fun resolveName(ip: String): String =
        runCatching {
            val name = InetAddress.getByName(ip).canonicalHostName
            if (name == ip) "" else name
        }.getOrDefault("")

    private fun isPortOpen(host: String, port: Int, timeoutMs: Int): Boolean =
        runCatching {
            Socket().use { s ->
                s.connect(java.net.InetSocketAddress(host, port), timeoutMs)
                true
            }
        }.getOrDefault(false)

    private fun readArp(): Map<String, String> {
        val map = mutableMapOf<String, String>()
        runCatching {
            File("/proc/net/arp").readLines().drop(1).forEach { line ->
                val cols = line.trim().split(Regex("\\s+"))
                if (cols.size >= 4) {
                    val ip = cols[0]
                    val flags = cols[2]
                    val mac = cols[3]
                    if (mac.contains(":") && flags.contains("2")) {
                        map[ip] = mac.uppercase()
                    }
                }
            }
        }
        return map
    }

    companion object {
        fun analyzeHosts(hosts: List<HostEntry>): List<Finding> {
            val findings = mutableListOf<Finding>()
            hosts.forEach { h ->
                if (5555 in h.openPorts) {
                    findings += finding(
                        h.ip, "ADB-Debug-Port offen", Severity.HIGH,
                        "Host ${h.ip}${if (h.hostname.isNotBlank()) " (${h.hostname})" else ""} " +
                            "bietet ADB auf Port 5555 – bei aktivem Netz-Debugging " +
                            "vollständige Gerätekontrolle möglich.",
                        "Port 5555/tcp offen",
                        "ADB über Netzwerk deaktivieren."
                    )
                }
                if (23 in h.openPorts) {
                    findings += finding(
                        h.ip, "Telnet-Dienst im LAN", Severity.MEDIUM,
                        "Host ${h.ip} bietet unverschlüsseltes Telnet an.",
                        "Port 23/tcp offen",
                        "Telnet durch SSH ersetzen."
                    )
                }
                if (445 in h.openPorts) {
                    findings += finding(
                        h.ip, "SMB-Directly erreichbar", Severity.MEDIUM,
                        "Host ${h.ip} exponiert SMB – Kompromittierungs-Surface " +
                            "(z. B. WannaCry/NotPetya-Klasse historisch).",
                        "Port 445/tcp offen",
                        "SMB-Zugriff auf vertrauenswürdige Hosts beschränken."
                    )
                }
            }
            return findings
        }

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
}
