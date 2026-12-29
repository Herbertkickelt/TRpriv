package de.trpriv.app

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import de.trpriv.app.core.fleet.AgentReport
import de.trpriv.app.core.fleet.FleetController
import de.trpriv.app.core.recon.FindingAnalyzer
import de.trpriv.app.core.recon.PortScanner
import de.trpriv.app.core.recon.ReconEngine
import de.trpriv.app.core.vuln.VulnProbe
import de.trpriv.app.data.Authorization
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.CampaignStatus
import de.trpriv.app.data.CampaignStore
import de.trpriv.app.data.Finding
import de.trpriv.app.data.FindingStatus
import de.trpriv.app.data.PortInfo
import de.trpriv.app.data.ScanResult
import de.trpriv.app.data.Target
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.UUID

/**
 * Zentrale Zustandsverwaltung: Kampagnen, Scan-Session, Authorization-Lock.
 * Erbt von [AndroidViewModel], damit die Standard-Factory den (Application)-Konstruktor
 * verwendet – mit plain [androidx.lifecycle.ViewModel] fällt sie auf den No-Arg-Konstruktor
 * zurück und die App stürzt beim Start ab (NoSuchMethodException).
 */
class AppViewModel(application: Application) : AndroidViewModel(application) {

    private val store = CampaignStore(application)
    val campaigns: StateFlow<List<Campaign>> = store.campaigns

    private val engine = ReconEngine()

    /** Bot-Fleet: Agent-Server (HTTP), Task-Queue, Agent-Verwaltung. */
    val fleet = FleetController()

    data class ScanState(
        val campaignId: String? = null,
        val running: Boolean = false,
        val log: List<String> = emptyList()
    )

    private val _scanState = MutableStateFlow(ScanState())
    val scanState: StateFlow<ScanState> = _scanState.asStateFlow()

    init {
        viewModelScope.launch { store.load() }
    }

    fun newCampaign(): Campaign = Campaign(
        id = UUID.randomUUID().toString(),
        createdAt = System.currentTimeMillis(),
        status = CampaignStatus.DRAFT.name
    )

    fun save(campaign: Campaign) {
        viewModelScope.launch { store.save(campaign) }
    }

    fun delete(id: String) {
        viewModelScope.launch { store.delete(id) }
    }

    /**
     * Dev-Komfort: setzt die markierte DEV-TEST-Freigabe ([Authorization.devTest]), damit Scans
     * während der Entwicklung nicht jedes Mal von Hand befüllt werden müssen. In Release-Builds
     * ein No-Op (BuildConfig.DEBUG) – der Authorization-Lock bleibt dort vollständig erhalten.
     */
    fun setDevAuthorization(campaign: Campaign) {
        if (!BuildConfig.DEBUG) return
        viewModelScope.launch {
            store.save(campaign.copy(authorization = Authorization.devTest()))
            appendLog(
                campaign.id,
                listOf("DEV-TEST-Freigabe eingesetzt (nur Debug-Build) – keine echte Freigabe.")
            )
        }
    }

    /** Übernimmt ein extern erzeugtes ScanResult (nmap-Import, Fleet-Agent) ins Engagement. */
    fun mergeScanResult(campaign: Campaign, result: ScanResult, logLines: List<String> = emptyList()) {
        viewModelScope.launch {
            val results = campaign.results.filter { it.targetId != result.targetId } + result
            val existing = campaign.findings.map { it.target to it.title }.toSet()
            val fresh = FindingAnalyzer.analyze(result)
                .filter { !existing.contains(it.target to it.title) }
            store.save(
                campaign.copy(
                    results = results,
                    findings = campaign.findings + fresh,
                    status = CampaignStatus.ACTIVE.name
                )
            )
            appendLog(campaign.id, logLines)
        }
    }

    /** Übernimmt ein Agent-Ergebnis als Scan ins Engagement (Ziel ggf. neu anlegen). */
    fun mergeAgentReport(campaign: Campaign, report: AgentReport) {
        val target = campaign.targets.firstOrNull { it.host == report.host }
            ?: Target(
                id = UUID.randomUUID().toString(),
                host = report.host,
                ports = report.openPorts.joinToString()
            )
        val result = ScanResult(
            targetId = target.id,
            host = report.host,
            timestamp = report.timestamp,
            ports = report.openPorts.map { PortInfo(port = it, service = PortScanner.service(it)) },
            http = emptyList(),
            durationMs = 0
        )
        val campaignWithTarget = if (campaign.targets.any { it.host == report.host }) campaign
        else campaign.copy(targets = campaign.targets + target)
        mergeScanResult(
            campaignWithTarget, result,
            listOf("Fleet-Agent: ${report.host} → ${report.openPorts.joinToString()}")
        )
    }

    /** Fügt externe Findings (WLAN-, Netzwerk-, SQLi-, TLS-, Sonden-Tool) einem Engagement hinzu. */
    fun addFindings(campaign: Campaign, newFindings: List<Finding>) {
        if (newFindings.isEmpty()) return
        viewModelScope.launch {
            val existing = campaign.findings.map { it.target to it.title }.toSet()
            val fresh = newFindings.filter { !existing.contains(it.target to it.title) }
            store.save(campaign.copy(findings = campaign.findings + fresh))
        }
    }

    /** Aktualisiert ein einzelnes Finding (Status, CVSS, …). */
    fun updateFinding(campaign: Campaign, findingId: String, update: (Finding) -> Finding) {
        viewModelScope.launch {
            store.save(
                campaign.copy(
                    findings = campaign.findings.map { if (it.id == findingId) update(it) else it }
                )
            )
        }
    }

    /** Finding-Lifecycle: OFFEN → BEHOBEN → VERIFIZIERT → OFFEN. */
    fun cycleFindingStatus(campaign: Campaign, findingId: String) {
        updateFinding(campaign, findingId) { f ->
            val next = when (f.status) {
                FindingStatus.FIXED.name -> FindingStatus.VERIFIED
                FindingStatus.VERIFIED.name -> FindingStatus.OPEN
                else -> FindingStatus.FIXED
            }
            f.status = next.name
            f
        }
    }

    fun appendLog(campaignId: String?, lines: List<String>) {
        if (lines.isEmpty()) return
        _scanState.update { s ->
            if (s.campaignId == campaignId && !s.running) {
                s.copy(log = (s.log + lines).takeLast(300))
            } else s
        }
    }

    /** Startet die Recon für alle Ziele – mit aktivem [AuthorizationLock] nur mit gültiger Freigabe. */
    fun startScan(campaign: Campaign) {
        if (_scanState.value.running) return

        val validTargets = campaign.targets.filter { it.host.isNotBlank() }
        if (validTargets.isEmpty()) {
            _scanState.value = ScanState(campaign.id, false, listOf("Kein Ziel mit Host definiert."))
            return
        }
        if (AuthorizationLock.ENABLED && !campaign.authorization.isActive()) {
            _scanState.value = ScanState(
                campaign.id, false,
                listOf(
                    "Autorisierung fehlt oder ist abgelaufen – aktive Scans blockiert (Authorization-Lock).",
                    "In den Engagement-Daten Freigabe-Name, Referenz und Zeitraum hinterlegen."
                )
            )
            return
        }

        _scanState.value = ScanState(
            campaign.id, true,
            listOf(
                if (AuthorizationLock.ENABLED) "Autorisierung geprüft: Freigabe ${campaign.authorization.authorizationRef}"
                else "Authorization-Lock deaktiviert – Scan ohne Freigabe-Prüfung."
            )
        )
        log("Ziele: ${validTargets.joinToString { it.host }}")

        viewModelScope.launch {
            var results = campaign.results.associateBy { it.targetId }
            var findings = campaign.findings.toList()
            try {
                for (target in validTargets) {
                    log("=== ${target.host} (Ports: ${target.ports}) ===")
                    val result = engine.scanTarget(target) { p -> log("${p.host}: ${p.message}") }
                    results = results + (result.targetId to result)

                    val existing = findings.map { it.target to it.title }.toSet()
                    val fresh = (FindingAnalyzer.analyze(result) +
                        VulnProbe.probe(result.host, result.ports.map { it.port }) {
                            log("${result.host}: $it")
                        })
                        .filter { !existing.contains(it.target to it.title) }
                    if (fresh.isNotEmpty()) {
                        findings = findings + fresh
                        log("${fresh.size} neue Feststellung(en) für ${result.host}")
                    }
                    store.save(
                        campaign.copy(
                            results = results.values.toList(),
                            findings = findings,
                            status = CampaignStatus.ACTIVE.name
                        )
                    )
                }
                log("Scan abgeschlossen.")
            } catch (e: Exception) {
                log("Fehler: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                _scanState.update { it.copy(running = false) }
            }
        }
    }

    private fun log(line: String) {
        _scanState.update { s -> s.copy(log = (s.log + line).takeLast(300)) }
    }
}
