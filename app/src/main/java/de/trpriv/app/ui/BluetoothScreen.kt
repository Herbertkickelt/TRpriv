package de.trpriv.app.ui

import android.Manifest
import android.os.Build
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.bt.BluetoothScanSession
import de.trpriv.app.core.bt.BtExploitDb
import de.trpriv.app.core.bt.btFinding
import de.trpriv.app.data.Campaign
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.sevColor

/** Bluetooth Pen-Test: Discovery + BLE-Scan, Exploit-Matching, Finding-Speicherung. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BluetoothScreen(vm: AppViewModel, onBack: () -> Unit) {
    val context = LocalContext.current
    val session = remember { BluetoothScanSession(context.applicationContext) }
    val found by session.found.collectAsStateWithLifecycle()
    val status by session.status.collectAsStateWithLifecycle()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    var saveCampaign by remember { mutableStateOf<Campaign?>(null) }
    var running by remember { mutableStateOf(false) }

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
        Column(
            Modifier.fillMaxSize().padding(padding).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                "Erkennt Geräte in Reichweite (Classic-Discovery + BLE) und prüft sie gegen die " +
                    "Bluetooth-Exploit-DB (BlueBorne, BlueFrag, KNOB, BIAS, SweynTooth, exponierte " +
                    "Services, IoT-OUIs). Nur autorisiert und mit eigenen/zugewiesenen Geräten testen.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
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
            if (status.isNotBlank()) {
                Text(status, style = MaterialTheme.typography.bodySmall)
            }

            // Ergebnis-Matching direkt beim Anzeigen
            if (found.isEmpty()) {
                Text(
                    "Noch keine Geräte gefunden.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(found, key = { it.address + it.ble }) { f ->
                        val hits = BtExploitDb.match(context.applicationContext, session.matchLine(f))
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    f.name.ifBlank { "(unbenannt)" },
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    "${f.address} · RSSI ${f.rssi} · ${if (f.ble) "BLE" else "Classic"}" +
                                        (if (f.deviceClass != 0) " · Klasse 0x${Integer.toHexString(f.deviceClass)}" else ""),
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
                        }
                    }
                }
            }

            HorizontalDivider()
            Text(
                "Treffer als Feststellungen speichern:",
                style = MaterialTheme.typography.titleSmall
            )
            CampaignPicker(campaigns, saveCampaign, allowNone = false) { saveCampaign = it }
            Button(
                enabled = saveCampaign != null && found.isNotEmpty(),
                onClick = {
                    val c = saveCampaign ?: return@Button
                    val findings = found.mapNotNull { f ->
                        val line = session.matchLine(f)
                        BtExploitDb.match(context.applicationContext, line)
                            .maxByOrNull { it.severity.ordinal }
                            ?.let { e ->
                                btFinding(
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
                            }
                    }.filterNotNull()
                    vm.addFindings(c, findings)
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Findings ins Engagement speichern") }
        }
    }
}
