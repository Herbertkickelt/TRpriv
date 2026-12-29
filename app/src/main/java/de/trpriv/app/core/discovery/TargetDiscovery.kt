package de.trpriv.app.core.discovery

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * Ziel-Findung ohne eingetragene IP:
 * – nmap Host-Discovery (Befehl für Termux + Parsing des -sn-Outputs)
 * – passive Internet-Recon über crt.sh (Zertifikatstransparenz): Hostnamen einer
 *   Domain sammeln und zu IPs auflösen. Rein lesend, nur öffentliche Daten.
 */
object TargetDiscovery {

    private val json = Json { ignoreUnknownKeys = true }

    data class ResolvedHost(val hostname: String, val ip: String)

    /** nmap-Ping-Discovery für ein CIDR (Ausführung in Termux). */
    fun nmapDiscoveryCommand(cidr: String): String =
        "nmap -sn -PE -PP -PS21,22,80,443,445,3389 -oN - ${cidr.trim()}"

    /**
     * Parst nmap-Discovery-Output (-oN): „Nmap scan report for <name> (<ip>)“
     * oder ohne DNS „Nmap scan report for <ip>“. Rückgabe: eindeutige IPs/Hosts.
     */
    fun parseNmapDiscovery(text: String): List<String> {
        val re = Regex("Nmap scan report for ([^\\s]+)(?: \\(([0-9a-fA-F.:]+)\\))?")
        return re.findAll(text).mapNotNull { m ->
            m.groupValues[2].ifBlank { m.groupValues[1] }
        }.distinct().toList()
    }

    /**
     * crt.sh: sammelt Hostnamen der Domain aus dem CT-Log und löst sie zu IPs auf
     * (max. [maxResolve] Hosts, um die Abfrage klein zu halten).
     */
    suspend fun crtshHosts(
        domainInput: String,
        maxResolve: Int = 40,
        onLog: suspend (String) -> Unit = {}
    ): List<ResolvedHost> = withContext(Dispatchers.IO) {
        val domain = domainInput.trim().removePrefix("*.").removePrefix("https://")
            .removePrefix("http://").removeSuffix("/")
        require(domain.contains('.')) { "Bitte eine Domain angeben (z. B. example.com)." }

        onLog("crt.sh-Abfrage für $domain …")
        val text = runCatching {
            val conn = URL("https://crt.sh/?q=%25.$domain&output=json").openConnection() as HttpURLConnection
            conn.connectTimeout = 15000
            conn.readTimeout = 60000
            conn.setRequestProperty("User-Agent", "TRpriv-TargetDiscovery/1.0 (authorized recon)")
            try {
                val status = conn.responseCode
                if (status !in 200..299) error("HTTP $status")
                conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }.getOrElse { throw IllegalArgumentException("crt.sh nicht erreichbar: ${it.message ?: it.javaClass.simpleName}") }
        require(text.length < 10_000_000) { "Antwort zu groß – abgelehnt." }

        // Hostnamen aus name_value (zeilengetrennt) sammeln
        val hostnames = runCatching {
            val arr = json.parseToJsonElement(text).jsonArray
            arr.flatMap { entry ->
                val nv = (entry as? kotlinx.serialization.json.JsonObject)?.get("name_value")
                (nv as? JsonPrimitive)?.content?.lines().orEmpty()
            }.map { it.trim().lowercase() }
        }.getOrElse { emptyList() }

        val cleaned = hostnames
            .filter { it == domain || it.endsWith(".$domain") }
            .map { it.removePrefix("*.") }
            .filter { it.isNotBlank() && !it.contains(' ') }
            .distinct()
            .take(maxResolve)

        onLog("${cleaned.size} Hostname(n) gefunden – DNS-Auflösung läuft …")
        if (cleaned.isEmpty()) return@withContext emptyList()

        coroutineScope {
            val semaphore = Semaphore(8)
            cleaned.map { host ->
                async {
                    semaphore.withPermit {
                        runCatching {
                            val addr = InetAddress.getAllByName(host).firstOrNull {
                                it.hostAddress != null
                            }
                            addr?.hostAddress?.let { ResolvedHost(host, it) }
                        }.getOrNull()
                    }
                }
            }.awaitAll().filterNotNull().distinctBy { it.ip }
        }.also { onLog("${it.size} Host(s) aufgelöst.") }
    }
}
