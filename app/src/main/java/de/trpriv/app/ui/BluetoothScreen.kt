package de.trpriv.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.bt.BluetoothScanSession
import de.trpriv.app.core.bt.BtExploitDb
import de.trpriv.app.core.bt.BtServiceProbe
import de.trpriv.app.core.bt.btFinding
import de.trpriv.app.core.exploits.ExploitEntry
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.BtDevice
import de.trpriv.app.data.BtDeviceStore
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Finding
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.sevColor
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.launch

/** Bluetooth Pen-Test: Discovery + BLE-Scan, Geräte-Aktionsmenü, Overtake-Autorisierungstest, Zielgeräte-Liste. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BluetoothScreen(vm: AppViewModel, onBack: () -> Unit) {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val session = remember { BluetoothScanSession(appContext) }
    val probe = remember { BtServiceProbe(appContext) }
    val store = remember { BtDeviceStore(appContext) }
    val scope = rememberCoroutineScope()
    val found by session.found.collectAsStateWithLifecycle()
    val status by session.status.collectAsStateWithLifecycle()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    val watchlist by store.devices.collectAsStateWithLifecycle()
    var saveCampaign by remember { mutableStateOf<Campaign?>(null) }
    var running by remember { mutableStateOf(false) }
    var sheetDevice by remember { mutableStateOf<BluetoothScanSession.BtFound?>(null) }
    var editDevice by remember { mutableStateOf<BtDevice?>(null) }
    var recheckDevice by remember { mutableStateOf<BtDevice?>(null) }

    LaunchedEffect(Unit) { store.load() }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { granted ->
        running = granted.values.all { it }
        if (running) session.startClassic()
        else session.status.value = "Berechtigungen fehlen – Scan nicht möglich."
    }

    fun startScan() {
        val missing = session.missingPermissions()
        if (missing.isNotEmpty()) {
            permissionLauncher.launch(missing.toTypedArray())
        } else {
            running = true
            session.startClassic()
            session.startBle()
        }
    }

    DisposableEffect(Unit) {
        onDispose { session.stop() }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Bluetooth Pen-Test") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            Modifier.fillMaxSize().padding(padding).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Text(
                    "Erkennt Geräte in Reichweite (Classic-Discovery + BLE), prüft sie gegen die " +
                        "Bluetooth-Exploit-DB und bietet pro Gerät ein Aktionsmenü: Exploit-Suche, " +
                        "Auto-Overtake-Test (Verbindung ohne Pairing), Schwachstellen-Detail, Zielgeräte-Liste, " +
                        "MAC kopieren/teilen. Nur autorisiert und mit eigenen/zugewiesenen Geräten testen – " +
                        "alle Tests prüfen nur Erreichbarkeit/Autorisierung, keine Datenübertragung.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { startScan() },
                        enabled = !running,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Scan starten")
                    }
                    OutlinedButton(
                        onClick = {
                            running = false
                            session.stop()
                            session.status.value = "Gestoppt."
                        },
                        enabled = running,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Filled.Close, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Stop")
                    }
                }
            }
            if (status.isNotBlank()) {
                item {
                    Text(status, style = MaterialTheme.typography.bodySmall)
                }
            }

            // --- Gefundene Geräte -------------------------------------------------
            item {
                Text("Gefundene Geräte (${found.size})", style = MaterialTheme.typography.titleSmall)
            }
            if (found.isEmpty()) {
                item {
                    Text(
                        "Noch keine Geräte gefunden.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(found, key = { "found:${it.address}:${it.ble}" }) { f ->
                    val hits = remember(f) {
                        BtExploitDb.matchDevice(appContext, session, f)
                    }
                    Card(
                        Modifier.fillMaxWidth().clickable { sheetDevice = f }
                    ) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(f.name.ifBlank { "(unbenannt)" }, style = MaterialTheme.typography.titleSmall)
                            Text(
                                "${f.address} · RSSI ${f.rssi} · ${if (f.ble) "BLE" else "Classic"}" +
                                    (if (f.deviceClass != 0) " · ${deviceClassLabel(f.deviceClass)}" else ""),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                            if (f.uuids.isNotEmpty()) {
                                Text(
                                    "UUIDs: ${f.uuids.joinToString(", ").take(120)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            hits.take(3).forEach { e ->
                                Surface(color = sevColor(e.severity), shape = MaterialTheme.shapes.small) {
                                    Text(
                                        "${e.severity.name} · ${e.title}${if (e.cve.isNotBlank()) " (${e.cve})" else ""}",
                                        Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color(0xFF101014)
                                    )
                                }
                            }
                            if (hits.size > 3) {
                                Text("+${hits.size - 3} weitere Treffer …", style = MaterialTheme.typography.labelSmall)
                            }
                            Text(
                                "Antippen für Aktionen (Exploit-Suche, Overtake-Test, Zielgeräte-Liste …)",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            item { HorizontalDivider() }

            // --- Zielgeräte-Liste (Watchlist) --------------------------------------
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Zielgeräte-Liste (${watchlist.size})",
                        style = MaterialTheme.typography.titleSmall,
                        modifier = Modifier.weight(1f)
                    )
                    if (watchlist.isNotEmpty()) {
                        OutlinedButton(onClick = { shareDeviceList(context, watchlist) }) {
                            Icon(Icons.Filled.Share, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Liste teilen")
                        }
                    }
                }
            }
            if (watchlist.isEmpty()) {
                item {
                    Text(
                        "Noch keine Zielgeräte gespeichert. Gefundene Geräte antippen und " +
                            "„In Zielgeräte-Liste sichern“ wählen – mit Alias/Notiz, erneutem " +
                            "DB-Check und Export.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(watchlist, key = { "watch:${it.address}" }) { d ->
                    WatchlistCard(
                        device = d,
                        onEdit = { editDevice = d },
                        onRecheck = { recheckDevice = d },
                        onDelete = { scope.launch {
                            runCatching { store.remove(d.address) }
                                .onFailure {
                                    Toast.makeText(appContext, "Löschen fehlgeschlagen: ${it.message ?: it.javaClass.simpleName}", Toast.LENGTH_SHORT).show()
                                }
                        } }
                    )
                }
            }

            item { HorizontalDivider() }

            // --- Treffer als Feststellungen speichern -------------------------------
            item {
                Text("Treffer als Feststellungen speichern:", style = MaterialTheme.typography.titleSmall)
            }
            item {
                CampaignPicker(campaigns, saveCampaign, allowNone = false) { saveCampaign = it }
            }
            item {
                Button(
                    enabled = saveCampaign != null && found.isNotEmpty(),
                    onClick = {
                        val c = saveCampaign ?: return@Button
                        val findings = found.mapNotNull { f ->
                            BtExploitDb.matchDevice(appContext, session, f)
                                .minByOrNull { it.severity.ordinal } // niedrigster Ordinal = höchste Schwere
                                ?.let { e -> exploitHitFinding(f, e) }
                        }
                        vm.addFindings(c, findings)
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Findings ins Engagement speichern") }
            }
        }
    }

    // --- Gerät-Aktionen (Bottom-Sheet) -------------------------------------------
    sheetDevice?.let { device ->
        DeviceActionSheet(
            device = device,
            session = session,
            probe = probe,
            vm = vm,
            campaigns = campaigns,
            isSaved = watchlist.any { it.address == device.address },
            onToggleWatchlist = { save ->
                scope.launch {
                    runCatching {
                        if (save) store.upsert(device.toBtDevice()) else store.remove(device.address)
                    }.onFailure {
                        Toast.makeText(appContext, "Zielgeräte-Liste: ${it.message ?: it.javaClass.simpleName}", Toast.LENGTH_SHORT).show()
                    }
                }
            },
            onDismiss = { sheetDevice = null }
        )
    }

    // --- Zielgerät bearbeiten (Alias/Notiz) --------------------------------------
    editDevice?.let { d ->
        EditDeviceDialog(
            device = d,
            onSave = { alias, note ->
                scope.launch {
                    runCatching {
                        store.save(
                            watchlist.map { if (it.address == d.address) it.copy(alias = alias, note = note) else it }
                        )
                    }.onSuccess { editDevice = null }
                        .onFailure {
                            Toast.makeText(appContext, "Speichern fehlgeschlagen: ${it.message ?: it.javaClass.simpleName}", Toast.LENGTH_SHORT).show()
                        }
                }
            },
            onDismiss = { editDevice = null }
        )
    }

    // --- Erneute Prüfung eines Zielgeräts gegen die BT-Exploit-DB -----------------
    recheckDevice?.let { d ->
        val f = remember(d) { d.toBtFound() }
        val hits = remember(d) { BtExploitDb.matchDevice(appContext, session, f) }
        AlertDialog(
            onDismissRequest = { recheckDevice = null },
            title = {
                Text("Erneute Prüfung: ${d.alias.ifBlank { d.name }.ifBlank { "(unbenannt)" }}")
            },
            text = {
                Column(
                    Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        d.address,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (hits.isEmpty()) {
                        Text(
                            "Keine Treffer in der BT-Exploit-DB für die gespeicherten Gerätedaten.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    } else {
                        hits.forEach { e ->
                            Surface(color = sevColor(e.severity), shape = MaterialTheme.shapes.small) {
                                Text(
                                    "${e.severity.name} · ${e.title}${if (e.cve.isNotBlank()) " (${e.cve})" else ""}",
                                    Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color(0xFF101014)
                                )
                            }
                            Text(
                                e.summary,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    CampaignPicker(campaigns, saveCampaign, allowNone = false) { saveCampaign = it }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = hits.isNotEmpty() && saveCampaign != null,
                    onClick = {
                        val c = saveCampaign ?: return@TextButton
                        vm.addFindings(c, hits.map { exploitHitFinding(f, it) })
                        recheckDevice = null
                    }
                ) { Text("Alle als Findings speichern") }
            },
            dismissButton = {
                TextButton(onClick = { recheckDevice = null }) { Text("Schließen") }
            }
        )
    }
}

// ---------------------------------------------------------------------------
// Gerät-Aktions-Sheet
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DeviceActionSheet(
    device: BluetoothScanSession.BtFound,
    session: BluetoothScanSession,
    probe: BtServiceProbe,
    vm: AppViewModel,
    campaigns: List<Campaign>,
    isSaved: Boolean,
    onToggleWatchlist: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var sheetCampaign by remember(device) { mutableStateOf<Campaign?>(null) }
    val hits = remember(device) {
        BtExploitDb.matchDevice(context.applicationContext, session, device)
    }

    var probing by remember(device) { mutableStateOf(false) }
    var logLines by remember(device) { mutableStateOf<List<String>>(emptyList()) }
    var probeResults by remember(device) { mutableStateOf<List<BtServiceProbe.ProbeResult>>(emptyList()) }
    val probeFindings =
        if (probeResults.isEmpty()) emptyList() else BtServiceProbe.probeFindings(device, probeResults)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // --- Gerät-Header ---
            Text(device.name.ifBlank { "(unbenannt)" }, style = MaterialTheme.typography.titleMedium)
            Text(
                "${device.address} · ${if (device.ble) "BLE" else "Classic"}" +
                    (if (device.deviceClass != 0) " · ${deviceClassLabel(device.deviceClass)}" else ""),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
            Text(
                "Empfang: RSSI ${device.rssi} dBm ${rssiBars(device.rssi)} (${rssiQuality(device.rssi)})",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(
                    Icons.Filled.Warning,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    "Autorisierter Einsatz: nur eigene/zugewiesene Geräte testen. " +
                        "Alle Tests prüfen nur Autorisierung – keine Datenübertragung.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            CampaignPicker(campaigns, sheetCampaign, allowNone = false) { sheetCampaign = it }

            // --- a) Exploit-Suche (auto) ---
            SectionTitle("Exploit-Suche (DB, automatisch)")
            if (hits.isEmpty()) {
                Text(
                    "Keine Treffer in der BT-Exploit-DB für die Gerätesignatur.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            hits.forEach { e ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Surface(color = sevColor(e.severity), shape = MaterialTheme.shapes.small) {
                            Text(
                                "${e.severity.name} · ${e.title}${if (e.cve.isNotBlank()) " (${e.cve})" else ""}",
                                Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                style = MaterialTheme.typography.labelSmall,
                                color = Color(0xFF101014)
                            )
                        }
                        if (e.summary.isNotBlank()) {
                            Text(e.summary, style = MaterialTheme.typography.bodySmall)
                        }
                        if (e.reference.isNotBlank()) {
                            Text(
                                "Referenz: ${e.reference}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            "Empfehlung: Patch-/Firmware-Stand prüfen; Services reduzieren, " +
                                "Discoverable-Mode deaktivieren, Secure Connections erzwingen.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedButton(
                            enabled = sheetCampaign != null,
                            onClick = {
                                val c = sheetCampaign ?: return@OutlinedButton
                                vm.addFindings(c, listOf(exploitHitFinding(device, e)))
                            }
                        ) { Text("Als Finding speichern") }
                    }
                }
            }
            if (hits.isNotEmpty()) {
                Button(
                    enabled = sheetCampaign != null,
                    onClick = {
                        val c = sheetCampaign ?: return@Button
                        vm.addFindings(c, hits.map { exploitHitFinding(device, it) })
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Alle als Findings speichern (${hits.size})") }
            }

            // --- b) Auto-Overtake-Test ---
            SectionTitle("Auto-Overtake-Test (Verbindung ohne Pairing)")
            Text(
                "Testet nur, ob Dienste ohne Autorisierung erreichbar sind – keine Datenübertragung, " +
                    "keine AT-Kommandos; ein erscheinender Pairing-Dialog ist abzulehnen (er ist selbst " +
                    "Evidence für erforderliche Authentifizierung).",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            // Aktive Maßnahme → konsistent zur Audit-Pipeline nur mit gültiger Freigabe (Authorization-Lock).
            val probeAllowed = !AuthorizationLock.ENABLED ||
                sheetCampaign?.authorization?.isActive() == true
            if (!probeAllowed) {
                Text(
                    "Overtake-Test erfordert ein oben ausgewähltes Engagement mit aktiver Freigabe " +
                        "(Authorization-Lock).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            OutlinedButton(
                enabled = !probing && probeAllowed,
                onClick = {
                    probing = true
                    probeResults = emptyList()
                    logLines = emptyList()
                    scope.launch {
                        try {
                            probeResults = probe.probe(device) { line ->
                                logLines = (logLines + line).takeLast(80)
                            }
                        } catch (e: Exception) {
                            logLines = logLines + "Test abgebrochen: ${e.message ?: e.javaClass.simpleName}"
                        } finally {
                            probing = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Filled.PlayArrow, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (probing) "Test läuft …" else "Test starten")
            }
            if (probing) {
                Text(
                    "Verbindungstests laufen – Gerät in Reichweite lassen.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            if (logLines.isNotEmpty()) {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Live-Log:", style = MaterialTheme.typography.labelSmall)
                        logLines.takeLast(15).forEach {
                            Text(
                                it,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
            if (probeResults.isNotEmpty()) {
                probeResults.forEach { r ->
                    val status = when {
                        r.connected && !r.authRequired -> "VERBUNDEN ohne Auth"
                        r.connected -> "verbunden (gepairt)"
                        else -> "abgelehnt"
                    }
                    Text(
                        "${r.serviceName}: $status (${r.ms} ms)" +
                            (if (r.servicesCount > 0) " · ${r.servicesCount} Dienste" else "") +
                            (if (r.error.isNotBlank()) " · ${r.error}" else ""),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = if (r.connected && !r.authRequired) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )
                }
            }
            if (!probing && probeResults.isNotEmpty()) {
                if (probeFindings.isNotEmpty()) {
                    Button(
                        enabled = sheetCampaign != null,
                        onClick = {
                            val c = sheetCampaign ?: return@Button
                            vm.addFindings(c, probeFindings)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("${probeFindings.size} Fund(e) als Findings speichern") }
                } else {
                    Text(
                        "Keine autorisierungslosen Verbindungen festgestellt – keine Funde.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // --- c) Schwachstellen-Detail ---
            SectionTitle("Schwachstellen-Detail")
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    DetailRow("Name", device.name.ifBlank { "(unbenannt)" })
                    DetailRow("MAC", device.address)
                    DetailRow("Modus", if (device.ble) "BLE" else "Classic")
                    DetailRow("RSSI", "${device.rssi} dBm (${rssiQuality(device.rssi)})")
                    if (device.deviceClass != 0) {
                        DetailRow("Geräteklasse", "0x${Integer.toHexString(device.deviceClass)}")
                        DetailRow("Kategorie", deviceClassLabel(device.deviceClass))
                        val services = serviceClassNames(device.deviceClass)
                        if (services.isNotEmpty()) {
                            DetailRow("Service-Class", services.joinToString(", "))
                        }
                    }
                    if (device.uuids.isEmpty()) {
                        Text(
                            "Keine Service-UUIDs bekannt (SDP-/Advertisement-abhängig).",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Text("Service-UUIDs:", style = MaterialTheme.typography.labelSmall)
                        device.uuids.forEach { u ->
                            Text(
                                "· ${uuidLabel(u)}  ($u)",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    if (hits.isEmpty()) {
                        Text(
                            "Keine DB-Treffer für dieses Gerät.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Text("Exploit-DB-Treffer (vollständig):", style = MaterialTheme.typography.labelSmall)
                        hits.forEach { e ->
                            Text(
                                "[${e.severity.name}] ${e.title}${if (e.cve.isNotBlank()) " (${e.cve})" else ""}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                e.summary,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (e.reference.isNotBlank()) {
                                Text(
                                    e.reference,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }

            // --- d) Zielgeräte-Liste + e) kopieren/teilen ---
            if (isSaved) {
                OutlinedButton(
                    onClick = { onToggleWatchlist(false) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.Delete, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Aus Zielgeräte-Liste entfernen")
                }
            } else {
                OutlinedButton(
                    onClick = { onToggleWatchlist(true) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("In Zielgeräte-Liste sichern")
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { copyMac(context, device.address) },
                    modifier = Modifier.weight(1f)
                ) { Text("MAC kopieren", maxLines = 1) }
                OutlinedButton(
                    onClick = { shareDevice(context, device, hits) },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.Share, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Gerätedaten teilen", maxLines = 1)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Zielgeräte-Liste
// ---------------------------------------------------------------------------

@Composable
private fun WatchlistCard(
    device: BtDevice,
    onEdit: () -> Unit,
    onRecheck: () -> Unit,
    onDelete: () -> Unit
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                device.alias.ifBlank { device.name }.ifBlank { "(unbenannt)" },
                style = MaterialTheme.typography.titleSmall
            )
            Text(
                "${device.address} · ${if (device.ble) "BLE" else "Classic"}" +
                    (if (device.lastSeen > 0) " · zuletzt ${formatTimestamp(device.lastSeen)}" else ""),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (device.note.isNotBlank()) {
                Text("Notiz: ${device.note}", style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(
                    onClick = onRecheck,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.Refresh, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Prüfen", maxLines = 1)
                }
                OutlinedButton(
                    onClick = onEdit,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.Edit, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Bearbeiten", maxLines = 1)
                }
                OutlinedButton(
                    onClick = onDelete,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.Delete, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Löschen", maxLines = 1)
                }
            }
        }
    }
}

@Composable
private fun EditDeviceDialog(
    device: BtDevice,
    onSave: (alias: String, note: String) -> Unit,
    onDismiss: () -> Unit
) {
    var alias by remember(device) { mutableStateOf(device.alias) }
    var note by remember(device) { mutableStateOf(device.note) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Zielgerät bearbeiten") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    device.address,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = alias,
                    onValueChange = { alias = it },
                    label = { Text("Alias") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("Notiz") }
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(alias.trim(), note.trim()) }) { Text("Speichern") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Abbrechen") }
        }
    )
}

// ---------------------------------------------------------------------------
// Hilfsfunktionen
// ---------------------------------------------------------------------------

@Composable
private fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleSmall)
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(110.dp)
        )
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(1f)
        )
    }
}

/** BT-DB-Treffer als Feststellung (bestehende Mechanik aus dem Bulk-Speichern). */
private fun exploitHitFinding(f: BluetoothScanSession.BtFound, e: ExploitEntry): Finding = btFinding(
    target = f.address,
    title = "Bluetooth: ${e.title}",
    sev = e.severity,
    desc = e.summary,
    evidence = "${f.name.ifBlank { "(unbenannt)" }} · ${f.address} · " +
        (if (f.ble) "BLE" else "Classic") +
        (if (e.cve.isNotBlank()) " · ${e.cve}" else ""),
    rec = "Patch-/Firmware-Stand prüfen; Services reduzieren, " +
        "Discoverable-Mode deaktivieren, Secure Connections erzwingen."
)

private fun BluetoothScanSession.BtFound.toBtDevice(): BtDevice {
    val now = System.currentTimeMillis()
    return BtDevice(
        address = address,
        name = name,
        rssi = rssi,
        deviceClass = deviceClass,
        ble = ble,
        servicesCsv = uuids.joinToString(","),
        savedAt = now,
        lastSeen = now
    )
}

private fun BtDevice.toBtFound(): BluetoothScanSession.BtFound = BluetoothScanSession.BtFound(
    name = name,
    address = address,
    rssi = rssi,
    deviceClass = deviceClass,
    ble = ble,
    uuids = servicesCsv.split(',').map { it.trim() }.filter { it.isNotBlank() }
)

private fun formatTimestamp(ts: Long): String =
    SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.ROOT).format(Date(ts))

/** Empfangsstärke als Balken (Classic-RSSI ist teils positiv → als -dBm deuten). */
private fun rssiBars(rssi: Int): String {
    val dbm = if (rssi > 0) -rssi else rssi
    val level = when {
        dbm >= -60 -> 8
        dbm >= -67 -> 7
        dbm >= -70 -> 6
        dbm >= -75 -> 5
        dbm >= -80 -> 4
        dbm >= -85 -> 3
        dbm >= -95 -> 2
        else -> 1
    }
    return "▁▂▃▄▅▆▇█".take(level)
}

private fun rssiQuality(rssi: Int): String {
    val dbm = if (rssi > 0) -rssi else rssi
    return when {
        dbm >= -60 -> "stark"
        dbm >= -70 -> "gut"
        dbm >= -80 -> "mittel"
        dbm >= -90 -> "schwach"
        else -> "sehr schwach"
    }
}

/** Bluetooth Class of Device: Major (Bits 8–12) + Minor (Bits 2–7) decodiert. */
private fun deviceClassLabel(cod: Int): String {
    val major = (cod shr 8) and 0x1F
    val minor = (cod shr 2) and 0x3F
    val majorName = when (major) {
        0 -> "Verschiedenes"
        1 -> "Computer"
        2 -> "Telefon"
        3 -> "Netzwerk"
        4 -> "Audio/Video"
        5 -> "Peripherie"
        6 -> "Imaging"
        7 -> "Wearable"
        8 -> "Spielzeug"
        9 -> "Gesundheit"
        31 -> "Unkategorisiert"
        else -> "Major $major"
    }
    val minorName = when (major) {
        1 -> when (minor) {
            1 -> "Desktop"; 2 -> "Server"; 3 -> "Laptop"; 4 -> "Handheld/PDA"; 5 -> "Palm/PDA"
            6 -> "Wearable"; 7 -> "Tablet"; else -> null
        }
        2 -> when (minor) {
            1 -> "Mobiltelefon"; 2 -> "Schnurlos"; 3 -> "Smartphone"; 4 -> "Modem"; 5 -> "ISDN"
            else -> null
        }
        4 -> when (minor) {
            1 -> "Headset (tragbar)"; 2 -> "Freisprecher"; 4 -> "Mikrofon"; 5 -> "Lautsprecher"
            6 -> "Kopfhörer"; 7 -> "Tragbares Audio"; 8 -> "Auto-Audio"; 9 -> "Set-Top-Box"
            10 -> "HiFi-Audio"; 11 -> "VCR"; 12 -> "Videokamera"; 13 -> "Camcorder"
            14 -> "Videomonitor"; 15 -> "Video-Display"; 16 -> "Videokonferenz"; 19 -> "Gaming"
            else -> null
        }
        5 -> when {
            minor and 0x10 != 0 && minor and 0x20 != 0 -> "Tastatur + Zeigegerät"
            minor and 0x10 != 0 -> "Tastatur"
            minor and 0x20 != 0 -> "Zeigegerät (Maus)"
            minor == 0x01 -> "Joystick"; minor == 0x02 -> "Gamepad"; minor == 0x03 -> "Fernbedienung"
            minor == 0x04 -> "Sensor"; minor == 0x05 -> "Digitizer"; minor == 0x06 -> "Card-Reader"
            minor == 0x07 -> "Stift"; minor == 0x08 -> "Barcode-Scanner"; else -> null
        }
        6 -> when (minor) {
            0 -> "Display"; 1 -> "Kamera"; 2 -> "Scanner"; 3 -> "Drucker"; else -> null
        }
        7 -> when (minor) {
            1 -> "Uhr"; 2 -> "Pager"; 3 -> "Jacke"; 4 -> "Helm"; 5 -> "Brille"; else -> null
        }
        8 -> when (minor) {
            1 -> "Roboter"; 2 -> "Fahrzeug"; 3 -> "Puppe"; 4 -> "Controller"; 5 -> "Spiel"; else -> null
        }
        9 -> when (minor) {
            1 -> "Blutdruckmonitor"; 4 -> "Herzfrequenz"; 7 -> "Waage"; 8 -> "Schrittzähler"
            9 -> "Body-Composition"; 13 -> "Blutzuckermessgerät"; else -> null
        }
        else -> null
    }
    return if (minorName != null) "$majorName · $minorName" else majorName
}

/** Service-Class-Bits (13–23) der Class of Device als Klartext. */
private fun serviceClassNames(cod: Int): List<String> = buildList {
    if (cod and (1 shl 13) != 0) add("Limited Discoverable")
    if (cod and (1 shl 14) != 0) add("LE Audio")
    if (cod and (1 shl 17) != 0) add("Rendering")
    if (cod and (1 shl 18) != 0) add("Capturing")
    if (cod and (1 shl 19) != 0) add("Object Transfer")
    if (cod and (1 shl 20) != 0) add("Audio")
    if (cod and (1 shl 21) != 0) add("Telephony")
    if (cod and (1 shl 22) != 0) add("Information")
}

/** Bekannte Service-UUIDs (16-Bit-Präfix) mit Klartext-Namen. */
private fun uuidLabel(uuid: String): String {
    val u = uuid.lowercase()
    return when {
        u.startsWith("00001101") -> "Serial Port (SPP)"
        u.startsWith("00001105") -> "OBEX Object Push"
        u.startsWith("00001106") -> "OBEX File Transfer"
        u.startsWith("00001108") -> "Headset (HSP)"
        u.startsWith("00001109") -> "Audio/Video (A2DP)"
        u.startsWith("0000110a") -> "Audio Source (A2DP)"
        u.startsWith("0000110b") -> "Audio Sink (A2DP)"
        u.startsWith("0000110c") -> "AV Remote Control (AVRCP)"
        u.startsWith("0000110d") -> "Advanced Audio (A2DP)"
        u.startsWith("0000110e") -> "AV Remote Control (AVRCP)"
        u.startsWith("0000110f") -> "PAN (Netzwerk)"
        u.startsWith("00001112") -> "Headset Audio-Gateway (HSP AG)"
        u.startsWith("0000111e") -> "Handsfree (HFP)"
        u.startsWith("0000111f") -> "Handsfree Audio-Gateway (HFP AG)"
        u.startsWith("00001124") -> "Human Interface Device (HID)"
        u.startsWith("0000112f") -> "Phonebook Access (PBAP)"
        u.startsWith("00001132") -> "Message Access (MAP)"
        u.startsWith("00001134") -> "Message Notification (MAP)"
        u.startsWith("00001800") -> "GATT: Generic Access"
        u.startsWith("00001801") -> "GATT: Generic Attribute"
        u.startsWith("0000180a") -> "GATT: Device Information"
        u.startsWith("0000180d") -> "GATT: Heart Rate"
        u.startsWith("0000180f") -> "GATT: Battery"
        u.startsWith("0000181a") -> "GATT: Environmental Sensing"
        u.startsWith("0000fe") -> "GATT: herstellerspezifisch"
        else -> "unbekannt"
    }
}

private fun copyMac(context: Context, mac: String) {
    val cm = context.getSystemService(ClipboardManager::class.java)
    if (cm != null) {
        cm.setPrimaryClip(ClipData.newPlainText("MAC", mac))
        Toast.makeText(context, "MAC kopiert: $mac", Toast.LENGTH_SHORT).show()
    }
}

/** ACTION_SEND mit Gerätedaten + DB-Treffern (Vorlage ReportScreen.shareReport). */
private fun shareDevice(context: Context, device: BluetoothScanSession.BtFound, hits: List<ExploitEntry>) {
    val text = buildString {
        appendLine("Bluetooth-Gerät (TRpriv Pen-Test)")
        appendLine("Name: ${device.name.ifBlank { "(unbenannt)" }}")
        appendLine("MAC: ${device.address}")
        appendLine("Modus: ${if (device.ble) "BLE" else "Classic"}")
        appendLine("RSSI: ${device.rssi} dBm (${rssiQuality(device.rssi)})")
        if (device.deviceClass != 0) {
            appendLine("Klasse: 0x${Integer.toHexString(device.deviceClass)} (${deviceClassLabel(device.deviceClass)})")
        }
        if (device.uuids.isNotEmpty()) {
            appendLine("Service-UUIDs: ${device.uuids.joinToString(", ")}")
        }
        if (hits.isNotEmpty()) {
            appendLine("Exploit-DB-Treffer:")
            hits.forEach { e ->
                appendLine("- [${e.severity.name}] ${e.title}${if (e.cve.isNotBlank()) " (${e.cve})" else ""}")
                if (e.reference.isNotBlank()) appendLine("  Referenz: ${e.reference}")
            }
        }
    }
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "BT-Gerät: ${device.name.ifBlank { device.address }}")
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, "Gerätedaten teilen"))
}

/** Export der kompletten Zielgeräte-Liste als Text. */
private fun shareDeviceList(context: Context, devices: List<BtDevice>) {
    val text = buildString {
        appendLine("TRpriv – Bluetooth-Zielgeräte-Liste (${devices.size} Geräte)")
        appendLine()
        devices.forEach { d ->
            appendLine("Zielgerät: ${d.alias.ifBlank { d.name }.ifBlank { "(unbenannt)" }}")
            appendLine("MAC: ${d.address}")
            appendLine("Modus: ${if (d.ble) "BLE" else "Classic"} · RSSI: ${d.rssi}")
            if (d.deviceClass != 0) {
                appendLine("Klasse: 0x${Integer.toHexString(d.deviceClass)} (${deviceClassLabel(d.deviceClass)})")
            }
            if (d.servicesCsv.isNotBlank()) appendLine("Service-UUIDs: ${d.servicesCsv}")
            if (d.note.isNotBlank()) appendLine("Notiz: ${d.note}")
            if (d.lastSeen > 0) appendLine("Zuletzt gesehen: ${formatTimestamp(d.lastSeen)}")
            appendLine()
        }
    }
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "TRpriv – Bluetooth-Zielgeräte-Liste")
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, "Zielgeräte-Liste teilen"))
}
