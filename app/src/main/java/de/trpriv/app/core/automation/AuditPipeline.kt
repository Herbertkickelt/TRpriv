package de.trpriv.app.core.automation

import de.trpriv.app.core.recon.FindingAnalyzer
import de.trpriv.app.core.recon.PortScanner
import de.trpriv.app.core.recon.ReconEngine
import de.trpriv.app.core.sqli.SqlInjectionTester
import de.trpriv.app.core.vuln.VulnProbe
import de.trpriv.app.core.web.CmsFingerprinter
import de.trpriv.app.core.web.CorsAuditor
import de.trpriv.app.core.web.DirectoryProbe
import de.trpriv.app.core.web.XssReflectionTester
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.CampaignStatus
import de.trpriv.app.data.CampaignStore
import de.trpriv.app.data.Finding
import de.trpriv.app.data.ScanResult
import de.trpriv.app.data.Target
import java.util.UUID

/**
 * Zentrale Audit-Pipeline: Recon → aktive Vuln-Sonden → TLS-Audit → Web-Sonden →
 * SQLi-/XSS-Prüfung (URLs mit GET-Parametern, plus Auto-Kandidaten ?id=1/?q=1 auf
 * Web-Roots) → CORS-/Cookie-Audit → CMS-/Tech-Fingerprint → Finding-Merge +
 * Persistenz.
 * Wird vom manuellen Scan, dem Auto-Audit (AppViewModel) und dem periodischen
 * Rescan-Worker (RescanWorker) gleichermaßen genutzt.
 */
object AuditPipeline {

    /** Führt die Pipeline für alle gültigen Ziele einer Kampagne aus und persistiert inkrementell. */
    suspend fun run(
        campaign: Campaign,
        store: CampaignStore,
        full: Boolean,
        onLog: suspend (String) -> Unit
    ): Campaign {
        var current = campaign
        val validTargets = current.targets.filter { it.host.isNotBlank() }
        if (validTargets.isEmpty()) {
            onLog("Kein Ziel mit Host definiert.")
            return current
        }

        val engine = ReconEngine()
        val results = mutableMapOf<String, ScanResult>()
        current.results.forEach { results[it.targetId] = it }
        val findings = current.findings.toMutableList()

        for (target in validTargets) {
            onLog("=== ${target.host} (Ports: ${target.ports}) ===")
            try {
                val result = engine.scanTarget(target) { p -> onLog("${p.host}: ${p.message}") }
                results[result.targetId] = result

                val fresh = mergeNew(findings, baseFindings(result, full) { onLog("${result.host}: $it") })
                onLog("${fresh.size} neue Feststellung(en) für ${result.host}")

                current = current.copy(
                    results = results.values.toList(),
                    findings = findings.toList(),
                    status = CampaignStatus.ACTIVE.name
                )
                store.save(current)
            } catch (e: Exception) {
                onLog("Fehler bei ${target.host}: ${e.message ?: e.javaClass.simpleName}")
            }
        }

        if (full) onLog("Audit-Pipeline abgeschlossen.")
        return current.copy(results = results.values.toList(), findings = findings.toList())
    }

    /** Basis-Feststellungen pro Scan-Ergebnis; mit [full] zusätzlich TLS, Web-Sonden und SQLi. */
    private suspend fun baseFindings(
        result: ScanResult,
        full: Boolean,
        onLog: suspend (String) -> Unit
    ): List<Finding> = buildList {
        addAll(FindingAnalyzer.analyze(result))
        addAll(VulnProbe.probe(result.host, result.ports.map { it.port }) { onLog(it) })
        if (!full) return@buildList
        addAll(TlsAndWeb.audit(result) { onLog(it) })
    }

    /** Fügt nur Findings hinzu, die (Ziel, Titel) noch nicht bekannt sind. */
    fun mergeNew(existing: List<Finding>, candidates: List<Finding>): List<Finding> {
        val seen = existing.map { it.target to it.title }.toSet()
        return candidates.filter { (it.target to it.title) !in seen }
    }

    /** TLS-Audit + Web-Sonden + CMS-/Tech-Fingerprint + SQLi/XSS + CORS/Cookie für ein Scan-Ergebnis (Auto-Audit-Erweiterung). */
    private object TlsAndWeb {
        suspend fun audit(result: ScanResult, onLog: suspend (String) -> Unit): List<Finding> {
            val out = mutableListOf<Finding>()
            val sqli = SqlInjectionTester()
            val xss = XssReflectionTester()
            val cors = CorsAuditor()
            val cms = CmsFingerprinter()

            val https = result.ports.filter { it.port == 443 || it.port == 8443 }
            for (p in https) {
                onLog("TLS-Audit ${result.host}:${p.port} …")
                out += de.trpriv.app.core.tls.TlsAuditor.audit(result.host, p.port) { onLog(it) }
            }

            for (h in result.http) {
                onLog("Web-Sonden ${h.url} …")
                out += DirectoryProbe.probe(h.url) { onLog(it) }

                onLog("CMS-/Tech-Fingerprint ${h.url} …")
                out += cms.toFindings(cms.fingerprint(h.url, emptyMap()) { onLog(it) })

                onLog("CORS-/Cookie-Audit ${h.url} …")
                out += cors.toFindings(cors.audit(h.url, emptyMap()) { onLog(it) })

                if (h.url.contains("?")) {
                    onLog("SQLi-Prüfung ${h.url} …")
                    out += sqli.test(h.url, emptyMap()) { onLog(it) }
                        .map { it.toFinding() }
                    onLog("XSS-Prüfung ${h.url} …")
                    out += xss.toFindings(xss.test(h.url, emptyMap()) { onLog(it) })
                }
            }

            // Auto-SQLi/XSS: Sonden-Endpunkte mit Parameter-Vermutung (id=1/q=1) gegen gefundene Web-Roots.
            for (h in result.http.take(3)) {
                val sqliCandidate = h.url.trimEnd('/') + "/?id=1"
                onLog("SQLi-Kandidat: $sqliCandidate")
                out += sqli.test(sqliCandidate, emptyMap()) { onLog(it) }
                    .map { it.toFinding() }
                val xssCandidate = h.url.trimEnd('/') + "/?q=1"
                onLog("XSS-Kandidat: $xssCandidate")
                out += xss.toFindings(xss.test(xssCandidate, emptyMap()) { onLog(it) })
            }
            return out
        }
    }

    private fun SqlInjectionTester.SqlFinding.toFinding() = Finding(
        id = UUID.randomUUID().toString(),
        target = url,
        title = "SQL-Injection: $param ($technique)",
        severity = severity,
        description = "Parameter '$param' an $url ist über die Technik '$technique' " +
            "injizierbar (Payload: $payload).",
        evidence = evidence,
        recommendation = "Parameterized Statements/Prepared Statements verwenden; " +
            "Eingaben validieren, DB-Account minimal befehlen.",
        createdAt = System.currentTimeMillis()
    )
}
