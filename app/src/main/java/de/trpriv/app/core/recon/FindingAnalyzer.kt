package de.trpriv.app.core.recon

import de.trpriv.app.data.Finding
import de.trpriv.app.data.ScanResult
import de.trpriv.app.data.Severity
import java.util.UUID

/** Leitet Feststellungen automatisch aus Scan-Ergebnissen ab. */
object FindingAnalyzer {

    private val RISKY_SERVICES = mapOf(
        21 to Severity.MEDIUM,   // ftp
        23 to Severity.HIGH,     // telnet
        445 to Severity.MEDIUM,  // smb
        3389 to Severity.MEDIUM, // rdp
        5900 to Severity.HIGH,   // vnc
        6379 to Severity.HIGH,   // redis
        9200 to Severity.HIGH,   // elasticsearch
        11211 to Severity.MEDIUM, // memcached
        2375 to Severity.CRITICAL, // docker api ohne tls
        27017 to Severity.HIGH   // mongodb
    )

    private val SECURITY_HEADERS = listOf(
        "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy",
        "Strict-Transport-Security", "Referrer-Policy"
    )

    fun analyze(result: ScanResult): List<Finding> {
        val findings = mutableListOf<Finding>()

        RISKY_SERVICES.forEach { (port, sev) ->
            if (result.ports.any { it.port == port }) {
                findings += finding(
                    result.host,
                    "${PortScanner.service(port).uppercase()}-Dienst exponiert",
                    sev,
                    "Port $port (${PortScanner.service(port)}) ist von außen erreichbar " +
                        "und sollte nicht direkt ins Internet exponiert sein.",
                    "Port $port/tcp offen",
                    "Dienst aus dem öffentlichen Netz nehmen (Firewall/VPN), Härtung und " +
                        "Zugriffsbeschränkung prüfen."
                )
            }
        }

        result.http.forEach { h ->
            if (h.server.isNotBlank()) {
                findings += finding(
                    h.url,
                    "Server-Version offengelegt",
                    Severity.LOW,
                    "Der Server-Header verrät Produkt und Version: \"${h.server}\" – " +
                        "erleichtert gezielte Ausnutzung bekannter Schwachstellen.",
                    "Server: ${h.server}",
                    "Versionsinformationen im Server-Header unterdrücken " +
                        "(z. B. ServerTokens Prod, nginx server_tokens off)."
                )
            }
            val missing = SECURITY_HEADERS.filterNot { hdr ->
                h.headers.keys.any { k -> k.equals(hdr, ignoreCase = true) }
            }
            if (missing.isNotEmpty() && h.status in 200..399) {
                findings += finding(
                    h.url,
                    "Fehlende Security-Header",
                    Severity.LOW,
                    "Fehlende Header: ${missing.joinToString()}.",
                    "Fehlt: ${missing.joinToString()}",
                    "Security-Header am Webserver/Reverse-Proxy ergänzen " +
                        "(CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)."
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
