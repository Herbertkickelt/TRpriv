package de.trpriv.app.core.recon

import de.trpriv.app.data.HttpInfo
import de.trpriv.app.data.PortInfo
import de.trpriv.app.data.ScanResult
import de.trpriv.app.data.Target
import kotlinx.coroutines.coroutineScope

/** Orchestriert Recon pro Ziel: Portscan -> Banner-Grab -> HTTP-Fingerprint. */
class ReconEngine {

    data class Progress(val host: String, val message: String)

    private val httpishPorts = setOf(80, 443, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8123, 8443, 8888, 9200)

    suspend fun scanTarget(
        target: Target,
        onProgress: suspend (Progress) -> Unit
    ): ScanResult = coroutineScope {
        val start = System.currentTimeMillis()
        val ports = PortScanner.parsePorts(target.ports)
        onProgress(Progress(target.host, "Portscan auf ${ports.size} Ports gestartet …"))

        val open = PortScanner.scan(target.host, ports) { p ->
            onProgress(Progress(target.host, "Port $p offen (${PortScanner.service(p)})"))
        }
        onProgress(
            Progress(
                target.host,
                if (open.isEmpty()) "Keine offenen Ports."
                else "${open.size} offene Ports: ${open.joinToString()}"
            )
        )

        val portInfos = open.map { port ->
            val banner = if (port in httpishPorts) "" else BannerGrab.grab(target.host, port)
            PortInfo(port = port, state = "open", service = PortScanner.service(port), banner = banner)
        }

        val http = mutableListOf<HttpInfo>()
        for (p in portInfos) {
            if (p.service.startsWith("http") || p.port in httpishPorts) {
                val tls = p.service == "https" || p.service == "https-alt" || p.port == 8443
                HttpFingerprinter.fingerprint(target.host, p.port, tls)?.let { http.add(it) }
            }
        }

        ScanResult(
            targetId = target.id,
            host = target.host,
            timestamp = System.currentTimeMillis(),
            ports = portInfos,
            http = http,
            durationMs = System.currentTimeMillis() - start
        )
    }
}
