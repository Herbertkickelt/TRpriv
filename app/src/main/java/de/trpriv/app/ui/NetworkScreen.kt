package de.trpriv.app.ui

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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.net.HostEntry
import de.trpriv.app.core.net.NetworkScanner
import de.trpriv.app.data.Finding
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.FindingRow
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetworkScreen(vm: AppViewModel, onBack: () -> Unit) {
    val scanner = remember { NetworkScanner() }
    val info = remember { scanner.localNetwork() }
    val scope = rememberCoroutineScope()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()

    var hosts by remember { mutableStateOf<List<HostEntry>>(emptyList()) }
    var scanning by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf<List<String>>(emptyList()) }
    var findings by remember { mutableStateOf<List<Finding>>(emptyList()) }
    var campaign by remember { mutableStateOf<de.trpriv.app.data.Campaign?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Netzwerk-Scan") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                }
            )
        }
    ) { padding ->
        if (info == null) {
            Column(
                Modifier.fillMaxSize().padding(padding).padding(32.dp),
                verticalArrangement = Arrangement.Center
            ) {
                Text(
                    "Kein lokales Netzwerk gefunden – mit WLAN verbunden?",
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        } else {
            LazyColumn(
                Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                item {
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text("Lokales Netz", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Interface ${info.interfaceName} · ${info.networkCidr}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                "Eigene IP: ${info.localIp}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
                item {
                    Button(
                        onClick = {
                            scanning = true
                            hosts = emptyList()
                            log = emptyList()
                            findings = emptyList()
                            scope.launch {
                                val found = scanner.scan(info) { h ->
                                    hosts = hosts + h
                                    log = (log + "${h.ip}  ${h.source}  ${h.openPorts.joinToString(",")}")
                                        .takeLast(200)
                                }
                                hosts = found
                                findings = NetworkScanner.analyzeHosts(found)
                                scanning = false
                            }
                        },
                        enabled = !scanning,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (scanning) {
                            CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(8.dp))
                            Text("Scan läuft … (${hosts.size} Hosts)")
                        } else {
                            Icon(Icons.Filled.PlayArrow, contentDescription = null)
                            Text("Netzwerk scennen (/${info.prefix})")
                        }
                    }
                }
                items(hosts, key = { it.ip }) { h ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    h.ip,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontFamily = FontFamily.Monospace
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    h.source,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (h.hostname.isNotBlank()) {
                                Text(h.hostname, style = MaterialTheme.typography.bodySmall)
                            }
                            if (h.mac.isNotBlank()) {
                                Text(
                                    "MAC ${h.mac}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (h.openPorts.isNotEmpty()) {
                                Text(
                                    "offen: ${h.openPorts.joinToString()}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }
                if (log.isNotEmpty()) {
                    item { Text("Log", style = MaterialTheme.typography.titleSmall) }
                    item {
                        Text(
                            log.takeLast(30).joinToString("\n"),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            style = MaterialTheme.typography.bodySmall
                        )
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
                                campaign?.let { c -> vm.addFindings(c, findings) }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Findings in Engagement speichern") }
                    }
                }
            }
        }
    }
}
