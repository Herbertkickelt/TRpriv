package de.trpriv.app.core.nmap

import de.trpriv.app.data.PortInfo
import de.trpriv.app.data.ScanResult

/** Parst nmap-Output im -oN-Format (PORT STATE SERVICE VERSION) in ein ScanResult. */
object NmapOutputParser {

    private val portLine = Regex(
        "^([0-9]+)/(tcp|udp)\\s+(open|closed|filtered)\\s+([^\\s]+)(.*)$",
        RegexOption.MULTILINE
    )

    fun parse(targetId: String, host: String, text: String): ScanResult {
        val ports = portLine.findAll(text).map { m ->
            PortInfo(
                port = m.groupValues[1].toInt(),
                state = m.groupValues[3],
                service = m.groupValues[4],
                banner = m.groupValues[5].trim()
            )
        }.toList()
        return ScanResult(
            targetId = targetId,
            host = host,
            timestamp = System.currentTimeMillis(),
            ports = ports,
            http = emptyList(),
            durationMs = 0
        )
    }
}
