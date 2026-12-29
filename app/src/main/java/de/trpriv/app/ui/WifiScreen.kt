package de.trpriv.app.ui

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.wifi.WifiScanner
import de.trpriv.app.core.wifi.WlanNetwork
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Finding
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.FindingRow
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WifiScreen(vm: AppViewModel, onBack: () -> Unit) {
    val context = LocalContext.current
    val scanner = remember { WifiScanner(context.applicationContext) }
    val scope = rememberCoroutineScope()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()

    var networks by remember { mutableStateOf<List<WlanNetwork>>(emptyList()) }
    var findings by remember { mutableStateOf<List<Finding>>(emptyList()) }
    var granted by remember { mutableStateOf(scanner.hasLocationPermission()) }
    var campaign by remember { mutableStateOf<Campaign?>(null) }
    var msg by remember { mutableStateOf("") }

    fun refresh() {
        scope.launch {
            scanner.startScan()
            delay(1500)
            networks = scanner.currentResults()
            findings = WifiScanner.analyze(networks)
        }
    }

    val launcher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { perms ->
        granted = perms.values.all { it }
        if (granted) refresh()
    }

    LaunchedEffect(Unit) {
        if (granted) refresh()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("WLAN-Scan") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (!granted) {
                item {
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                "Standort-Berechtigung nötig",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                "Android verlangt für WLAN-Scan-Ergebnisse die Standort-Berechtigung " +
                                    "(der Standort-Dienst muss zusätzlich aktiv sein).",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Button(onClick = {
                                launcher.launch(
                                    arrayOf(
                                        Manifest.permission.ACCESS_FINE_LOCATION,
                                        Manifest.permission.ACCESS_COARSE_LOCATION
                                    )
                                )
                            }) { Text("Berechtigung anfordern") }
                        }
                    }
                }
            }
            item {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(enabled = granted, onClick = { refresh() }) { Text("Aktualisieren") }
                    Text(
                        "${networks.size} Netzwerke",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            if (granted && networks.isEmpty()) {
                item {
                    Text(
                        "Keine Ergebnisse – Standort-Dienst prüfen und aktualisieren " +
                            "(Android drosselt Scans: ca. 4 pro 2 Minuten).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            items(networks, key = { it.bssid }) { n ->
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                n.ssid.ifBlank { "(versteckt)" },
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.weight(1f)
                            )
                            Surface(
                                color = when {
                                    n.security == "WPA3" || n.security == "WPA2" ->
                                        MaterialTheme.colorScheme.primaryContainer
                                    n.security == "Offen" || n.security == "WEP" ->
                                        MaterialTheme.colorScheme.errorContainer
                                    else -> MaterialTheme.colorScheme.secondaryContainer
                                },
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    n.security,
                                    Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        }
                        Text(
                            "${n.bssid} · Kanal ${n.channel} · ${n.levelDbm} dBm · ${n.cipher}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            if (findings.isNotEmpty()) {
                item {
                    Text(
                        "Feststellungen (${findings.size})",
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                items(findings, key = { it.id }) { f -> FindingRow(f) }
                item { CampaignPicker(campaigns, campaign) { campaign = it } }
                item {
                    Button(
                        enabled = campaign != null,
                        onClick = {
                            campaign?.let { c ->
                                vm.addFindings(c, findings)
                                msg = "${findings.size} Feststellung(en) in «${c.name}» gespeichert."
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Findings in Engagement speichern") }
                }
                if (msg.isNotBlank()) {
                    item {
                        Text(
                            msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                }
            }
        }
    }
}
