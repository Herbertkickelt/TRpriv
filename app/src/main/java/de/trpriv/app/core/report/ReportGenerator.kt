package de.trpriv.app.core.report

import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.FindingStatus
import de.trpriv.app.data.Severity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Erzeugt den Markdown-Report für ein Engagement. */
object ReportGenerator {

    private val df = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.GERMANY)

    fun generate(campaign: Campaign): String = buildString {
        appendLine("# Red-Team-Engagement: ${campaign.name}")
        appendLine()
        appendLine("Erstellt: ${df.format(Date())} · Tool: TRpriv")
        appendLine()

        appendLine(if (AuthorizationLock.ENABLED) "## Auftraggeber & Autorisierung" else "## Auftraggeber")
        appendLine("- Auftraggeber: ${campaign.client.ifBlank { "—" }}")
        if (AuthorizationLock.ENABLED) {
            appendLine("- Autorisiert durch: ${campaign.authorization.authorizedBy.ifBlank { "—" }}")
            appendLine("- Referenz (Vertrag/Freigabe): ${campaign.authorization.authorizationRef.ifBlank { "—" }}")
            appendLine("- Gültigkeit: ${campaign.authorization.validFrom.ifBlank { "—" }} bis ${campaign.authorization.validUntil.ifBlank { "—" }}")
            if (campaign.authorization.isDevTest()) {
                appendLine("- ⚠ HINWEIS: DEV-TEST-Freigabe (Debug-Build) – kein echtes Mandat, nicht für Kunden bestimmt.")
            }
            if (campaign.authorization.rulesOfEngagement.isNotEmpty()) {
                appendLine("- Rules of Engagement:")
                campaign.authorization.rulesOfEngagement.forEach { appendLine("  - $it") }
            }
        }
        appendLine()

        appendLine("## Executive Summary")
        val bySev = campaign.findings.groupBy { it.severity }
        appendLine("${campaign.findings.size} Feststellung(en) aus ${campaign.results.size} Scan(s) über ${campaign.targets.size} Ziel(e):")
        Severity.entries.forEach { s ->
            appendLine("- **${s.name}: ${bySev[s]?.size ?: 0}**")
        }
        val fixed = campaign.findings.count {
            it.status == FindingStatus.FIXED.name || it.status == FindingStatus.VERIFIED.name
        }
        appendLine("- **Fix-Rate: $fixed / ${campaign.findings.size}** (behoben oder verifiziert)")
        appendLine()

        appendLine("## Scope (Ziele)")
        campaign.targets.forEach { t ->
            appendLine("- `${t.host.ifBlank { "—" }}` (Ports: ${t.ports})${if (t.label.isNotBlank()) " — ${t.label}" else ""}")
        }
        appendLine()

        appendLine("## Recon-Ergebnisse")
        if (campaign.results.isEmpty()) appendLine("_Keine Scans durchgeführt._")
        campaign.results.forEach { r ->
            appendLine("### ${r.host} (${df.format(Date(r.timestamp))})")
            if (r.ports.isEmpty()) {
                appendLine("Keine offenen Ports im gescannten Bereich.")
            } else {
                r.ports.forEach { p ->
                    appendLine("- Port ${p.port}/tcp **${p.state}** — ${p.service}" +
                        if (p.banner.isNotBlank()) " — Banner: `${p.banner.take(120)}`" else "")
                }
            }
            r.http.forEach { h ->
                appendLine("- HTTP ${h.status} ${h.url} — Server: ${h.server.ifBlank { "—" }}" +
                    if (h.title.isNotBlank()) " — Titel: \"${h.title}\"" else "")
            }
            appendLine()
        }

        appendLine("## Feststellungen (Findings)")
        if (campaign.findings.isEmpty()) {
            appendLine("_Keine Feststellungen._")
        } else {
            campaign.findings.sortedBy { it.severity.ordinal }.forEachIndexed { i, f ->
                val statusMarker = when (f.status) {
                    FindingStatus.FIXED.name -> " [BEHOBEN]"
                    FindingStatus.VERIFIED.name -> " [VERIFIZIERT]"
                    else -> ""
                }
                val cvssNote = if (f.cvss > 0.0) " (CVSS ${"%.1f".format(f.cvss)})" else ""
                appendLine("### F${i + 1} [${f.severity.name}]$statusMarker ${f.title}$cvssNote")
                appendLine("- Ziel: `${f.target}`")
                if (f.cvssVector.isNotBlank()) {
                    appendLine("- CVSS-Vektor: `${f.cvssVector}`")
                }
                appendLine("- Beschreibung: ${f.description}")
                appendLine("- Evidence: `${f.evidence}`")
                appendLine("- Empfehlung: ${f.recommendation}")
                appendLine()
            }
        }

        appendLine("---")
        appendLine(
            "_TRpriv: automatisierte Red-Team-Plattform. Nur für autorisierte Engagements" +
                (if (AuthorizationLock.ENABLED) " gemäß oben genannter Freigabe" else "") + "._"
        )
    }
}
