package de.trpriv.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Create
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.BuildConfig
import de.trpriv.app.core.exploits.ExploitDb
import de.trpriv.app.core.exploits.ExploitMatch
import de.trpriv.app.core.discovery.TargetDiscovery
import de.trpriv.app.core.net.HostEntry
import de.trpriv.app.core.net.NetworkScanner
import de.trpriv.app.core.report.Cvss31
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Finding
import de.trpriv.app.data.FindingStatus
import de.trpriv.app.data.Severity
import de.trpriv.app.data.Target
import de.trpriv.app.ui.components.CvssDialog
import de.trpriv.app.ui.components.NmapDialog
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val df = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.GERMANY)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CampaignDetailScreen(
    vm: AppViewModel,
    id: String,
    onEdit: () -> Unit,
    onReport: () -> Unit
) {
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    val scan by vm.scanState.collectAsStateWithLifecycle()
    val campaign = campaigns.firstOrNull { it.id == id }
    if (campaign == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text("Engagement nicht gefunden.")
        }
        return
    }

    val authOk = campaign.authorization.isActive()
    val campaignScan = if (scan.campaignId == campaign.id) scan else null
    var showNmapFor by remember { mutableStateOf<Target?>(null) }
    var netScanOpen by remember { mutableStateOf(false) }
    var netScanning by remember { mutableStateOf(false) }
    var netFound by remember { mutableStateOf<List<HostEntry>>(emptyList()) }
    var netSelected by remember { mutableStateOf<Set<String>>(emptySet()) }
    var netMsg by remember { mutableStateOf("") }
    // nmap Host-Discovery
    var nmOpen by remember { mutableStateOf(false) }
    var nmCidr by remember { mutableStateOf("") }
    var nmOutput by remember { mutableStateOf("") }
    var nmFound by remember { mutableStateOf<List<String>>(emptyList()) }
    var nmSel by remember { mutableStateOf<Set<String>>(emptySet()) }
    // Internet-Suche (crt.sh)
    var iOpen by remember { mutableStateOf(false) }
    var iDomain by remember { mutableStateOf("") }
    var iBusy by remember { mutableStateOf(false) }
    var iHosts by remember { mutableStateOf<List<TargetDiscovery.ResolvedHost>>(emptyList()) }
    var iSel by remember { mutableStateOf<Set<String>>(emptySet()) }
    var iMsg by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val exploitMatches = remember(campaign.results) {
        ExploitDb.matchCampaign(context.applicationContext, campaign)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(campaign.name.ifBlank { "Engagement" }) },
                actions = {
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Filled.Create, contentDescription = "Bearbeiten")
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Authorization-Banner (nur bei aktivem Lock)
            if (AuthorizationLock.ENABLED) item {
                val devAuth = campaign.authorization.isDevTest()
                Card(
                    Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = when {
                            devAuth -> Color(0xFF332A10)
                            authOk -> Color(0xFF13291A)
                            else -> Color(0xFF33130F)
                        }
                    )
                ) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            if (authOk) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                            contentDescription = null,
                            tint = when {
                                devAuth -> Color(0xFFFFB300)
                                authOk -> Color(0xFF81C784)
                                else -> Color(0xFFFFB300)
                            }
                        )
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text(
                                when {
                                    devAuth -> "DEV-TEST-Freigabe (nur Debug-Build)"
                                    authOk -> "Autorisierung aktiv"
                                    else -> "Authorization-Lock: blockiert"
                                },
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                when {
                                    devAuth -> "Keine echte Freigabe – nur für Entwicklung/Test mit eigenen Hosts."
                                    authOk -> "Freigabe ${campaign.authorization.authorizationRef} · " +
                                        campaign.authorization.authorizedBy
                                    else -> "Keine gültige Freigabe – aktive Scans blockiert."
                                },
                                style = MaterialTheme.typography.bodySmall
                            )
                            if (!authOk && BuildConfig.DEBUG) {
                                TextButton(onClick = { vm.setDevAuthorization(campaign) }) {
                                    Text("Dev-Freigabe setzen (nur Debug-Build)")
                                }
                            }
                        }
                    }
                }
            }

            item { Text("Ziele & Recon", style = MaterialTheme.typography.titleMedium) }

            if (campaign.targets.none { it.host.isNotBlank() }) {
                item {
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                "Kein Ziel mit Host definiert.",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                "Gerät-Netzwerkscan durchführen, um erreichbare IPs im lokalen " +
                                    "Netz zu finden? Gefundene Hosts können direkt als Ziele übernommen " +
                                    "werden (ohne Portangabe werden die wichtigsten Ports geprüft).",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Button(
                                onClick = { netScanOpen = true },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Filled.Search, contentDescription = null)
                                Spacer(Modifier.width(8.dp))
                                Text("Netzwerk-Scan & IP-Auswahl")
                            }
                            OutlinedButton(
                                onClick = { nmOpen = true },
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("nmap Host-Discovery (Termux)") }
                            OutlinedButton(
                                onClick = { iOpen = true },
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Internet-Suche (crt.sh, Domain)") }
                        }
                    }
                }
            } else {
                items(campaign.targets, key = { it.id }) { t ->
                    val result = campaign.results.firstOrNull { it.targetId == t.id }
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                t.host.ifBlank { "—" },
                                style = MaterialTheme.typography.titleSmall
                            )
                            if (t.label.isNotBlank()) {
                                Text(
                                    t.label,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Text(
                                "Ports: ${t.ports.ifBlank { "(leer → Top-Ports)" }}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (result == null) {
                                Text(
                                    "Noch nicht gescannt",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                Text(
                                    "Scan ${df.format(Date(result.timestamp))} · " +
                                        "${result.ports.size} offene Ports · ${result.durationMs / 1000}s",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                result.ports.forEach { p ->
                                    Text(
                                        "  :${p.port}  ${p.service}" +
                                            if (p.banner.isNotBlank()) "  «${p.banner.take(60)}»" else "",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                                result.http.forEach { h ->
                                    Text(
                                        "  HTTP ${h.status} ${h.url} ${h.server}",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                            TextButton(onClick = { showNmapFor = t }) {
                                Text("nmap")
                            }
                        }
                    }
                }
            }

            // Scan-Steuerung + Automatisierung
            item {
                Button(
                    onClick = { vm.startFullAudit(campaign) },
                    enabled = campaignScan?.running != true,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (campaignScan?.running == true) {
                        CircularProgressIndicator(
                            Modifier.size(16.dp), strokeWidth = 2.dp
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Audit läuft …")
                    } else {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Auto-Audit (Recon → Sonden → TLS → Web → SQLi)")
                    }
                }
                OutlinedButton(
                    onClick = { vm.startScan(campaign) },
                    enabled = campaignScan?.running != true,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Nur Recon + Vuln-Sonden") }

                HorizontalDivider()
                Text("Automatisierung", style = MaterialTheme.typography.titleSmall)
                Text(
                    "Periodischer Rescan: volle Audit-Pipeline im Hintergrund (WorkManager, " +
                        "überlebt Neustarts). Ergebnis landet automatisch in diesem Engagement.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Aus", 6 to "6 h", 24 to "24 h", 168 to "7 d").forEach { (h, label) ->
                        val selected = campaign.autoRescanHours == h
                        OutlinedButton(
                            onClick = { vm.setAutoRescan(campaign, h) },
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = if (selected) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.onSurface
                            )
                        ) { Text(if (selected) "● $label" else label) }
                    }
                }
                if (campaign.autoRescanHours > 0) {
                    Text(
                        "Aktiv: Rescan alle ${campaign.autoRescanHours} h (auch nach Neustart).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
            }

            // Live-Log
            if (campaignScan != null && campaignScan.log.isNotEmpty()) {
                item { Text("Scan-Log", style = MaterialTheme.typography.titleMedium) }
                items(campaignScan.log.takeLast(200)) { line ->
                    Text(
                        line,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(horizontal = 4.dp)
                    )
                }
            }

            // Findings
            item {
                Text(
                    "Feststellungen (${campaign.findings.size})",
                    style = MaterialTheme.typography.titleMedium
                )
            }
            if (campaign.findings.isEmpty()) {
                item {
                    Text(
                        "Keine Feststellungen.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(
                    campaign.findings.sortedBy { it.severity.ordinal },
                    key = { it.id }
                ) { f ->
                    FindingsCard(
                        f,
                        onCycleStatus = { vm.cycleFindingStatus(campaign, f.id) },
                        onCvssSet = { score, vector ->
                            vm.updateFinding(campaign, f.id) {
                                it.cvss = score
                                it.cvssVector = vector
                                it.severity = Cvss31.severityOf(score)
                                it
                            }
                        }
                    )
                }
            }

            if (exploitMatches.isNotEmpty()) {
                item {
                    Text(
                        "Passende Exploits (Datenbank)",
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                items(exploitMatches, key = { it.entry.id + it.target }) { m ->
                    ExploitCard(m)
                }
            }

            item {
                OutlinedButton(
                    onClick = onReport,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.List, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Report erzeugen")
                }
            }
        }
    }

    showNmapFor?.let { t ->
        NmapDialog(
            target = t,
            campaign = campaign,
            vm = vm,
            onDismiss = { showNmapFor = null }
        )
    }

    // Netzwerk-Scan zur IP-Auswahl (wenn kein Ziel-Host definiert ist)
    if (netScanOpen) {
        AlertDialog(
            onDismissRequest = { if (!netScanning) netScanOpen = false },
            title = { Text("Gerät-Netzwerkscan") },
            text = {
                Column(
                    Modifier.heightIn(max = 380.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (netScanning) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(8.dp))
                            Text("Suche Hosts … (${netFound.size} gefunden)")
                        }
                    }
                    if (netMsg.isNotBlank()) {
                        Text(netMsg, style = MaterialTheme.typography.bodySmall)
                    }
                    netFound.forEach { h ->
                        val selected = h.ip in netSelected
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable {
                                    netSelected =
                                        if (selected) netSelected - h.ip else netSelected + h.ip
                                },
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                if (selected) Icons.Filled.CheckCircle else Icons.Filled.Search,
                                contentDescription = null,
                                tint = if (selected) Color(0xFF81C784) else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(h.ip, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    buildString {
                                        if (h.hostname.isNotBlank()) append(h.hostname + " · ")
                                        if (h.mac.isNotBlank()) append(h.mac + " · ")
                                        append("Ports: " + h.openPorts.joinToString(","))
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !netScanning && netSelected.isNotEmpty(),
                    onClick = {
                        vm.addNetworkTargets(campaign, netSelected.toList())
                        netScanOpen = false
                        netFound = emptyList()
                        netSelected = emptySet()
                    }
                ) { Text("${netSelected.size} als Ziele übernehmen") }
            },
            dismissButton = {
                TextButton(enabled = !netScanning, onClick = { netScanOpen = false }) {
                    Text("Abbrechen")
                }
            }
        )

        // Scan starten, sobald der Dialog offen ist
        val scanner = remember { NetworkScanner() }
        LaunchedEffect(Unit) {
            if (!netScanning && netFound.isEmpty() && netMsg.isBlank()) {
                netScanning = true
                val info = scanner.localNetwork()
                if (info == null) {
                    netMsg = "Kein lokales Netz gefunden (WLAN/Mobile)."
                } else {
                    netMsg = "Netz ${info.networkCidr} wird gescannt …"
                    netFound = scanner.scan(info) { }
                    netMsg = "${netFound.size} Host(s) gefunden – antippen zum Übernehmen."
                }
                netScanning = false
            }
        }
    }

    // nmap Host-Discovery: Befehl für Termux generieren, Output einfügen, Hosts wählen
    if (nmOpen) {
        val clipboard = LocalClipboardManager.current
        val command = remember(nmCidr) { TargetDiscovery.nmapDiscoveryCommand(nmCidr.ifBlank { "<CIDR>" }) }
        AlertDialog(
            onDismissRequest = { nmOpen = false },
            title = { Text("nmap Host-Discovery") },
            text = {
                Column(
                    Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = nmCidr,
                        onValueChange = { nmCidr = it },
                        label = { Text("CIDR (z. B. 192.168.1.0/24)") },
                        modifier = Modifier.fillMaxWidth(), singleLine = true
                    )
                    Text(
                        "1. Befehl antippen → kopieren, in Termux ausführen:",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        command,
                        fontFamily = FontFamily.Monospace, fontSize = 11.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { clipboard.setText(AnnotatedString(command)) }
                    )
                    Text(
                        "2. nmap-Output hier einfügen:",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = nmOutput,
                        onValueChange = { nmOutput = it },
                        label = { Text("nmap-Output (-oN)") },
                        modifier = Modifier.fillMaxWidth(), minLines = 4
                    )
                    OutlinedButton(
                        enabled = nmOutput.isNotBlank(),
                        onClick = {
                            nmFound = TargetDiscovery.parseNmapDiscovery(nmOutput)
                            nmSel = emptySet()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Auswerten") }
                    if (nmFound.isNotEmpty()) {
                        Text(
                            "${nmFound.size} Host(s) – antippen zum Auswählen:",
                            style = MaterialTheme.typography.bodySmall
                        )
                        nmFound.forEach { ip ->
                            val selected = ip in nmSel
                            Row(
                                Modifier.fillMaxWidth().clickable {
                                    nmSel = if (selected) nmSel - ip else nmSel + ip
                                },
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    if (selected) Icons.Filled.CheckCircle else Icons.Filled.Search,
                                    contentDescription = null,
                                    tint = if (selected) Color(0xFF81C784) else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(ip)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = nmSel.isNotEmpty(),
                    onClick = {
                        vm.addNetworkTargets(campaign, nmSel.toList())
                        nmOpen = false
                        nmFound = emptyList()
                        nmSel = emptySet()
                        nmOutput = ""
                    }
                ) { Text("${nmSel.size} als Ziele übernehmen") }
            },
            dismissButton = {
                TextButton(onClick = { nmOpen = false }) { Text("Abbrechen") }
            }
        )
    }

    // Passive Internet-Suche: crt.sh-Zertifikatstransparenz + DNS-Auflösung
    if (iOpen) {
        AlertDialog(
            onDismissRequest = { if (!iBusy) iOpen = false },
            title = { Text("Internet-Suche (crt.sh)") },
            text = {
                Column(
                    Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Passive Recon über das Certificate-Transparency-Log: findet öffentlich " +
                            "dokumentierte Hostnamen der Domain und löst sie zu IPs auf.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = iDomain,
                            onValueChange = { iDomain = it },
                            label = { Text("Domain (z. B. example.com)") },
                            modifier = Modifier.weight(1f), singleLine = true
                        )
                        Button(
                            enabled = !iBusy && iDomain.contains("."),
                            onClick = {
                                iBusy = true; iMsg = ""; iHosts = emptyList(); iSel = emptySet()
                                scope.launch {
                                    try {
                                        iHosts = TargetDiscovery.crtshHosts(iDomain) { iMsg = it }
                                        iMsg = if (iHosts.isEmpty()) "Keine auflösbaren Hosts gefunden."
                                        else "${iHosts.size} Host(s) – antippen zum Auswählen."
                                    } catch (e: Exception) {
                                        iMsg = e.message ?: e.javaClass.simpleName
                                    }
                                    iBusy = false
                                }
                            }
                        ) {
                            if (iBusy) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                            else Text("Suchen")
                        }
                    }
                    if (iMsg.isNotBlank()) {
                        Text(iMsg, style = MaterialTheme.typography.bodySmall)
                    }
                    iHosts.forEach { h ->
                        val selected = h.hostname in iSel
                        Row(
                            Modifier.fillMaxWidth().clickable {
                                iSel = if (selected) iSel - h.hostname else iSel + h.hostname
                            },
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                if (selected) Icons.Filled.CheckCircle else Icons.Filled.Search,
                                contentDescription = null,
                                tint = if (selected) Color(0xFF81C784) else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(h.hostname, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    h.ip,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = iSel.isNotEmpty(),
                    onClick = {
                        val byName = iHosts.associate { it.hostname to it.ip }
                        vm.addNetworkTargets(campaign, iSel.mapNotNull { byName[it] })
                        iOpen = false
                        iHosts = emptyList()
                        iSel = emptySet()
                    }
                ) { Text("${iSel.size} als Ziele übernehmen") }
            },
            dismissButton = {
                TextButton(enabled = !iBusy, onClick = { iOpen = false }) { Text("Abbrechen") }
            }
        )
    }
}

@Composable
private fun ExploitCard(m: ExploitMatch) {
    Card(Modifier.fillMaxWidth()) {
        Column(
            Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    color = severityColor(m.entry.severity),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        m.entry.severity.name,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = Color(0xFF101014)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    m.entry.title,
                    style = MaterialTheme.typography.titleSmall,
                    modifier = Modifier.weight(1f)
                )
            }
            if (m.entry.cve.isNotBlank()) {
                Text(
                    m.entry.cve,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary
                )
            }
            if (m.entry.summary.isNotBlank()) {
                Text(m.entry.summary, style = MaterialTheme.typography.bodySmall)
            }
            Text(
                "Ziel: ${m.target} · Fund: ${m.evidence}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun FindingsCard(
    f: Finding,
    onCycleStatus: () -> Unit,
    onCvssSet: (Double, String) -> Unit
) {
    var cvssOpen by remember { mutableStateOf(false) }
    val statusColor = when (f.status) {
        FindingStatus.FIXED.name -> MaterialTheme.colorScheme.secondary
        FindingStatus.VERIFIED.name -> Color(0xFF81C784)
        else -> MaterialTheme.colorScheme.error
    }
    val statusLabel = when (f.status) {
        FindingStatus.FIXED.name -> "BEHOBEN"
        FindingStatus.VERIFIED.name -> "VERIFIZIERT"
        else -> "OFFEN"
    }

    Card(Modifier.fillMaxWidth()) {
        Column(
            Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    color = severityColor(f.severity),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        f.severity.name,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = Color(0xFF101014)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    f.title,
                    style = MaterialTheme.typography.titleSmall,
                    modifier = Modifier.weight(1f)
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    color = statusColor.copy(alpha = 0.25f),
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.clickable { onCycleStatus() }
                ) {
                    Text(
                        statusLabel,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor
                    )
                }
                if (f.cvss > 0.0) {
                    Text(
                        "CVSS ${"%.1f".format(f.cvss)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
                Spacer(Modifier.weight(1f))
                TextButton(onClick = { cvssOpen = true }) {
                    Text("CVSS", style = MaterialTheme.typography.labelMedium)
                }
            }
            Text(
                f.target,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (f.description.isNotBlank()) {
                Text(f.description, style = MaterialTheme.typography.bodySmall)
            }
            if (f.evidence.isNotBlank()) {
                Text(
                    "Evidence: ${f.evidence}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (f.recommendation.isNotBlank()) {
                Text("→ ${f.recommendation}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }

    if (cvssOpen) {
        CvssDialog(
            initial = Cvss31.parse(f.cvssVector) ?: Cvss31.Metrics(),
            onDismiss = { cvssOpen = false },
            onSave = { _, score, vector ->
                onCvssSet(score, vector)
                cvssOpen = false
            }
        )
    }
}

private fun severityColor(s: Severity): Color = when (s) {
    Severity.CRITICAL -> Color(0xFFFF1744)
    Severity.HIGH -> Color(0xFFFF5252)
    Severity.MEDIUM -> Color(0xFFFFB300)
    Severity.LOW -> Color(0xFF4DD0E1)
    Severity.INFO -> Color(0xFF9E9E9E)
}
