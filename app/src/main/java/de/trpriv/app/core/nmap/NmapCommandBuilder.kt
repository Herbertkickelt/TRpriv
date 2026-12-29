package de.trpriv.app.core.nmap

import de.trpriv.app.core.recon.PortScanner

/** Erzeugt den nmap-Aufruf (Ausführung in Termux, Output-Import via NmapOutputParser). */
object NmapCommandBuilder {

    fun build(host: String, ports: String): String {
        val portList = PortScanner.parsePorts(ports).joinToString(",")
        return buildString {
            append("nmap -Pn -sV --open")
            if (portList.isNotBlank()) {
                append(" -p").append(portList)
            }
            append(" -oN - ").append(host)
        }
    }
}
