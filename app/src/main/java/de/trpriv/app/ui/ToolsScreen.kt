package de.trpriv.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.R
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Target
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.NmapDialog

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ToolsScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
    onWifi: () -> Unit,
    onNetwork: () -> Unit,
    onSqli: () -> Unit,
    onExploits: () -> Unit,
    onFleet: () -> Unit,
    onTls: () -> Unit,
    onWebProbe: () -> Unit,
    onBluetooth: () -> Unit,
    onNfc: () -> Unit,
    onWebAudit: () -> Unit,
    onSelftest: () -> Unit
) {
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()

    var nmapOpen by remember { mutableStateOf(false) }
    var nmapRun by remember { mutableStateOf(false) }
    var nmapCampaign by remember { mutableStateOf<Campaign?>(null) }
    var nmapTarget by remember { mutableStateOf<Target?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Tools") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize().padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                if (AuthorizationLock.ENABLED) {
                    "Werkzeuge für autorisierte Engagements – aktive Maßnahmen nur mit gültiger Freigabe (Authorization-Lock)."
                } else {
                    "Werkzeuge für autorisierte Engagements – nur mit Einverständnis des Eigentümers einsetzen."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            ToolCard(Icons.Filled.LocationOn, "WLAN-Scan", "Umgebung: Netze, Verschlüsselung, Schwachstellen (WEP/offen/TKIP)", onWifi)
            ToolCard(Icons.Filled.Home, "Netzwerk-Scan", "LAN-Discovery: Hosts, MACs, offene Ports im Subnetz", onNetwork)
            ToolCard(Icons.Filled.Search, "nmap-Integration", "Befehl pro Ziel erzeugen, Output importieren (Termux)") { nmapOpen = true }
            ToolCard(Icons.Filled.Warning, "SQL-Injection-Test", "Heuristischer Detektor: fehler-/booles-/zeitbasiert", onSqli)
            ToolCard(Icons.Filled.Lock, "TLS-Audit", "Protokolle, Cipher, Zertifikat (Ablauf/Self-Signed/Hostname), HSTS", onTls)
            ToolCard(Icons.Filled.Search, "Web-Sonden", "robots.txt + Wortliste: .git, .env, Backups, Admin-Flächen, Actuator", onWebProbe)
            ToolCard(painterResource(R.drawable.ic_shield), "Web-Härte-Check", "XSS-Reflexion, CORS-Fehlkonfiguration, Cookie-Flags (HttpOnly/Secure/SameSite)", onWebAudit)
            ToolCard(Icons.Filled.List, "Exploit-Datenbank", "Lokale CVE-DB mit Banner-Matching, per URL importierbar", onExploits)
            ToolCard(Icons.Filled.Send, "Bot-Fleet", "Agenten auf autorisierten Hosts steuern, Scans verteilen", onFleet)
            ToolCard(Icons.Filled.List, "Bluetooth Pen-Test", "Discovery + BLE, Exploit-DB (BlueBorne, BlueFrag, KNOB, BIAS …)", onBluetooth)
            ToolCard(Icons.Filled.LocationOn, "NFC", "Tags erfassen (UID/NDEF) und datenseitig imitieren (HCE)", onNfc)
            ToolCard(
                Icons.Filled.CheckCircle, "Selbsttest (localhost)",
                "Startet einen absichtlich verwundbaren Testserver auf 127.0.0.1 und auditet ihn – " +
                    "verifiziert die Web-Detektoren am eigenen Gerät",
                onSelftest
            )
        }
    }

    if (nmapOpen) {
        AlertDialog(
            onDismissRequest = { nmapOpen = false },
            title = { Text("nmap: Ziel wählen") },
            text = {
                Column(
                    Modifier
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    CampaignPicker(campaigns, nmapCampaign, allowNone = false) {
                        nmapCampaign = it
                        nmapTarget = null
                    }
                    nmapCampaign?.let { c ->
                        if (c.targets.isEmpty()) {
                            Text(
                                "Engagement hat keine Ziele.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        c.targets.forEach { t ->
                            OutlinedButton(
                                onClick = {
                                    nmapTarget = t
                                    nmapOpen = false
                                    nmapRun = true
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    t.host.ifBlank { "—" } + "  (${t.ports})",
                                    textAlign = TextAlign.Start
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { nmapOpen = false }) { Text("Abbrechen") }
            }
        )
    }

    if (nmapRun) {
        val t = nmapTarget
        val c = nmapCampaign
        if (t != null && c != null) {
            NmapDialog(
                target = t,
                campaign = c,
                vm = vm,
                onDismiss = {
                    nmapRun = false
                    nmapTarget = null
                }
            )
        }
    }
}

@Composable
private fun ToolCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) = ToolCard({ Icon(icon, null, tint = MaterialTheme.colorScheme.primary) }, title, subtitle, onClick)

@Composable
private fun ToolCard(
    painter: Painter,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) = ToolCard({ Icon(painter, null, tint = MaterialTheme.colorScheme.primary) }, title, subtitle, onClick)

@Composable
private fun ToolCard(
    icon: @Composable () -> Unit,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    Card(
        Modifier
            .fillMaxWidth()
            .clickable { onClick() }
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            icon()
            Spacer(Modifier.width(12.dp))
            Column {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
