package de.trpriv.app

import android.app.Application
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import de.trpriv.app.core.recon.FindingAnalyzer
import de.trpriv.app.core.recon.ReconEngine
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.CampaignStatus
import de.trpriv.app.data.CampaignStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.UUID

/** Zentrale Zustandsverwaltung: Kampagnen, Scan-Session, Authorization-Lock. */
class AppViewModel(application: Application) : ViewModel() {

    private val store = CampaignStore(application)
    val campaigns: StateFlow<List<Campaign>> = store.campaigns

    private val engine = ReconEngine()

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

    /** Startet die Recon für alle Ziele – nur mit gültiger Freigabe (Authorization-Lock). */
    fun startScan(campaign: Campaign) {
        if (_scanState.value.running) return

        val validTargets = campaign.targets.filter { it.host.isNotBlank() }
        if (validTargets.isEmpty()) {
            _scanState.value = ScanState(campaign.id, false, listOf("Kein Ziel mit Host definiert."))
            return
        }
        if (!campaign.authorization.isActive()) {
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
            listOf("Autorisierung geprüft: Freigabe ${campaign.authorization.authorizationRef}")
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
                    val fresh = FindingAnalyzer.analyze(result)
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
