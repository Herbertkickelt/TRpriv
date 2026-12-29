package de.trpriv.app

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import de.trpriv.app.core.automation.AuditPipeline
import de.trpriv.app.core.automation.RescanWorker
import android.content.Intent
import de.trpriv.app.core.fleet.AgentReport
import de.trpriv.app.core.nfc.NfcReader
import de.trpriv.app.core.fleet.FleetController
import de.trpriv.app.core.recon.FindingAnalyzer
import de.trpriv.app.core.selftest.LocalTestServer
import de.trpriv.app.core.recon.PortScanner
import de.trpriv.app.data.Authorization
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.CampaignStatus
import de.trpriv.app.data.CampaignStore
import de.trpriv.app.data.Finding
import de.trpriv.app.data.FindingStatus
import de.trpriv.app.data.NfcTagStore
import de.trpriv.app.data.PortInfo
import de.trpriv.app.data.ScanResult
import de.trpriv.app.data.Target
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Zentrale Zustandsverwaltung: Kampagnen, Scan-Session, Authorization-Lock.
 * Erbt von [AndroidViewModel], damit die Standard-Factory den (Application)-Konstruktor
 * verwendet – mit plain [androidx.lifecycle.ViewModel] fällt sie auf den No-Arg-Konstruktor
 * zurück und die App stürzt beim Start ab (NoSuchMethodException).
 */
class AppViewModel(application: Application) : AndroidViewModel(application) {

    /** Persistenz-Kampagnen-Store; öffentlich, damit die Liste (Backup-Export/Import) direkt nutzen kann. */
    val store = CampaignStore(application)
    val campaigns: StateFlow<List<Campaign>> = store.campaigns

    /** Erfasste NFC-Tags (Nfc-Screen) – Laden beim Start. */
    val nfcStore = NfcTagStore(application)

    init {
        viewModelScope.launch { store.load() }
        viewModelScope.launch { nfcStore.load() }
    }

    /** NFC-Intents aus MainActivity: Tag erfassen. */
    fun handleNfcIntent(intent: Intent?) {
        if (!NfcReader.isTagIntent(intent)) return
        val intent = intent ?: return
        val tag = NfcReader.read(intent) ?: return
        viewModelScope.launch { nfcStore.capture(tag) }
    }

    /** Bot-Fleet: Agent-Server (HTTP), Task-Queue, Agent-Verwaltung. */
    val fleet = FleetController()

    /** Lokaler Testserver (Selbsttest am eigenen Gerät, bindet nur 127.0.0.1). */
    val selftestPort: Int get() = LocalTestServer.boundPort

    /**
     * Selbsttest: startet den lokalen Testserver, legt/aktualisiert die Kampagne
     * «Localhost-Selbsttest» (Ziel 127.0.0.1:<port>) an und startet das Auto-Audit.
     * Die Kampagne erhält die markierte DEV-TEST-Freigabe ([Authorization.devTest]):
     * Ziel ist das eigene Gerät, somit ist die Freigabe gerechtfertigt – und der
     * aktive Authorization-Lock blockiert den Selbsttest nicht.
     * [onReady] liefert die Kampagnen-ID für die Navigation.
     */
    fun runSelftest(onReady: (String) -> Unit) {
        val port = LocalTestServer.start()
        if (port <= 0) {
            _scanState.value = ScanState(null, false, listOf("Selbsttest-Server konnte nicht starten (Port belegt?)."))
            return
        }
        val id = "selftest-localhost"
        val campaign = Campaign(
            id = id,
            name = "Localhost-Selbsttest",
            client = "Eigenes Gerät",
            authorization = Authorization.devTest(),
            targets = listOf(
                Target(id = "selftest-target", host = "127.0.0.1", ports = "$port")
            ),
            createdAt = System.currentTimeMillis()
        )
        viewModelScope.launch {
            store.save(campaign)
            onReady(id)
            // Kurz warten, bis der Detail-Screen die Kampagne geladen hat, dann Audit starten.
            kotlinx.coroutines.delay(500)
            startFullAudit(store.campaigns.value.firstOrNull { it.id == id } ?: campaign)
        }
    }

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

    /** Fügt gefundene Netzwerk-Hosts als Ziele hinzu (ohne Duplikate, Ports leer = Top-Ports). */
    fun addNetworkTargets(campaign: Campaign, ips: List<String>) {
        val existing = campaign.targets.map { it.host }.toSet()
        val fresh = ips.filter { it.isNotBlank() && it !in existing }
            .map { Target(id = UUID.randomUUID().toString(), host = it) }
        if (fresh.isEmpty()) return
        viewModelScope.launch { store.save(campaign.copy(targets = campaign.targets + fresh)) }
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

    /**
     * Startet den Scan-Modus der Audit-Pipeline (Recon + Vuln-Sonden) für alle Ziele –
     * mit aktivem [AuthorizationLock] nur mit gültiger Freigabe.
     */
    fun startScan(campaign: Campaign) = launchPipeline(campaign, full = false)

    /**
     * Auto-Audit: volle Pipeline – Recon, Vuln-Sonden, TLS-Audit, Web-Sonden, SQLi-Prüfung.
     * Ein Tastendruck, alles andere läuft automatisch und wird inkrementell persistiert.
     */
    fun startFullAudit(campaign: Campaign) = launchPipeline(campaign, full = true)

    private fun launchPipeline(campaign: Campaign, full: Boolean) {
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
                when {
                    AuthorizationLock.ENABLED -> "Autorisierung geprüft: Freigabe ${campaign.authorization.authorizationRef}"
                    full -> "Auto-Audit gestartet (Recon → Sonden → TLS → Web → SQLi)."
                    else -> "Authorization-Lock deaktiviert – Scan ohne Freigabe-Prüfung."
                }
            )
        )
        log("Ziele: ${validTargets.joinToString { it.host }}")

        viewModelScope.launch {
            try {
                AuditPipeline.run(campaign, store, full) { log(it) }
                log(if (full) "Auto-Audit abgeschlossen." else "Scan abgeschlossen.")
            } catch (e: Exception) {
                log("Fehler: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                _scanState.update { it.copy(running = false) }
            }
        }
    }

    /**
     * Periodischen Rescan setzen (WorkManager). Stunden = 0 schaltet die Periodik ab.
     * Die Einstellung wird in der Kampagne persistiert; WorkManager stellt die Periodik
     * nach Gerätestart selbstständig wieder her.
     */
    fun setAutoRescan(campaign: Campaign, hours: Int) {
        val wm = WorkManager.getInstance(getApplication<Application>())
        val name = RescanWorker.rescanWorkName(campaign.id)
        if (hours <= 0) {
            wm.cancelUniqueWork(name)
        } else {
            val request = PeriodicWorkRequestBuilder<RescanWorker>(hours.toLong(), TimeUnit.HOURS)
                .setInputData(workDataOf(RescanWorker.KEY_CAMPAIGN_ID to campaign.id))
                .build()
            wm.enqueueUniquePeriodicWork(name, ExistingPeriodicWorkPolicy.REPLACE, request)
        }
        viewModelScope.launch {
            store.save(campaign.copy(autoRescanHours = hours))
            appendLog(
                campaign.id,
                listOf(
                    if (hours > 0) "Automatisierung: Rescan alle $hours h geplant."
                    else "Automatisierung: periodischer Rescan deaktiviert."
                )
            )
        }
    }

    private fun log(line: String) {
        _scanState.update { s -> s.copy(log = (s.log + line).takeLast(300)) }
    }
}
