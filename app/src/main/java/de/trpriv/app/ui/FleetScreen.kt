package de.trpriv.app.ui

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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.fleet.Agent
import de.trpriv.app.core.fleet.AgentReport
import de.trpriv.app.core.fleet.AgentScriptGenerator
import de.trpriv.app.core.fleet.AgentTask
import de.trpriv.app.core.net.NetworkScanner
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Target
import de.trpriv.app.ui.components.CampaignPicker
import java.util.UUID

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FleetScreen(vm: AppViewModel, onBack: () -> Unit) {
    val fleet = vm.fleet
    val agents by fleet.agents.collectAsStateWithLifecycle()
    val reports by fleet.reports.collectAsStateWithLifecycle()
    val running by fleet.serverRunning.collectAsStateWithLifecycle()
    val serverLog by fleet.serverLog.collectAsStateWithLifecycle()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    val netInfo = remember { NetworkScanner().localNetwork() }
    val clipboard = LocalClipboardManager.current

    var portText by remember { mutableStateOf(fleet.port.toString()) }
    var addOpen by remember { mutableStateOf(false) }
    var scriptAgent by remember { mutableStateOf<Agent?>(null) }
    var taskAgent by remember { mutableStateOf<Agent?>(null) }
    var mergeRep by remember { mutableStateOf<AgentReport?>(null) }

    val serverUrl = remember(netInfo, portText) {
        val ip = netInfo?.localIp ?: "IP-DES-TELEFONS"
        "http://$ip:${portText.toIntOrNull() ?: fleet.port}"
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Bot-Fleet steuern") },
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("Agent-Server (HTTP)", style = MaterialTheme.typography.titleMedium)
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedTextField(
                                value = portText,
                                onValueChange = {
                                    portText = it
                                    fleet.port = it.toIntOrNull() ?: fleet.port
                                },
                                label = { Text("Port") },
                                enabled = !running,
                                modifier = Modifier.width(120.dp),
                                singleLine = true
                            )
                            Button(onClick = { if (running) fleet.stopServer() else fleet.startServer() }) {
                                if (!running) {
                                    Icon(Icons.Filled.PlayArrow, contentDescription = null)
                                    Spacer(Modifier.width(4.dp))
                                }
                                Text(if (running) "Stoppen" else "Starten")
                            }
                        }
                        Text(
                            if (running) "Läuft: $serverUrl"
                            else "Gestoppt – nach Start erreichbar unter: $serverUrl",
                            style = MaterialTheme.typography.bodySmall,
                            color = if (running) Color(0xFF81C784)
                            else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        TextButton(onClick = { clipboard.setText(AnnotatedString(serverUrl)) }) {
                            Text("Server-URL kopieren")
                        }
                        Text(
                            "Agenten (Python-Script) verbinden sich von autorisierten Hosts – " +
                                "Token-geschützt, Poll alle 5 s.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (serverLog.isNotEmpty()) {
                            Text("Server-Log:", style = MaterialTheme.typography.titleSmall)
                            serverLog.takeLast(15).forEach { line ->
                                Text(
                                    line,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }

            item { Text("Agenten (Bots)", style = MaterialTheme.typography.titleMedium) }
            if (agents.isEmpty()) {
                item {
                    Text(
                        "Noch keine Agenten – mit «+ Agent anlegen» ein Python-Script erzeugen " +
                            "und auf einem autorisierten Host starten.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(agents, key = { it.id }) { a ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(a.name, style = MaterialTheme.typography.titleSmall)
                                    val seen = if (a.lastSeen == 0L) "noch nie verbunden"
                                    else "zuletzt vor ${maxOf(1, (System.currentTimeMillis() - a.lastSeen) / 1000)} s"
                                    Text(
                                        "ID ${a.id.take(8)} … · $seen",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                IconButton(onClick = { fleet.removeAgent(a.id) }) {
                                    Icon(Icons.Filled.Delete, contentDescription = "Entfernen")
                                }
                            }
                            Text(
                                "Offene Tasks: ${a.pendingTasks.size} · erledigt: ${a.completedTasks}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = { taskAgent = a }) { Text("Task zuweisen") }
                                TextButton(onClick = { scriptAgent = a }) { Text("Script") }
                            }
                        }
                    }
                }
            }
            item {
                OutlinedButton(onClick = { addOpen = true }, modifier = Modifier.fillMaxWidth()) {
                    Text("+ Agent anlegen")
                }
            }

            if (reports.isNotEmpty()) {
                item {
                    Text(
                        "Ergebnisse (${reports.size})",
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                items(reports) { r ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val agentName = agents.firstOrNull { it.id == r.agentId }?.name
                                ?: r.agentId.take(8)
                            Text(
                                "${r.host} · ${r.openPorts.size} Ports",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                "von $agentName · ${r.openPorts.joinToString()}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            TextButton(onClick = { mergeRep = r }) {
                                Text("→ Engagement übernehmen")
                            }
                        }
                    }
                }
            }
        }
    }

    if (addOpen) {
        var name by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { addOpen = false },
            title = { Text("Agent anlegen") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Name (z. B. «server-01»)") },
                        singleLine = true
                    )
                    Text(
                        "Danach erscheint das Python-Script zum Kopieren/Ausführen.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = name.isNotBlank(),
                    onClick = {
                        val agent = fleet.addAgent(name)
                        addOpen = false
                        scriptAgent = agent
                    }
                ) { Text("Anlegen") }
            },
            dismissButton = {
                TextButton(onClick = { addOpen = false }) { Text("Abbrechen") }
            }
        )
    }

    scriptAgent?.let { a ->
        ScriptDialog(agent = a, serverUrl = serverUrl, onDismiss = { scriptAgent = null })
    }

    taskAgent?.let { a ->
        TaskDialog(
            agent = a,
            campaigns = campaigns,
            onQueue = { task ->
                fleet.queueTask(a.id, task)
                taskAgent = null
            },
            onCancel = { taskAgent = null }
        )
    }

    mergeRep?.let { r ->
        MergeDialog(
            report = r,
            campaigns = campaigns,
            onMerge = { c ->
                vm.mergeAgentReport(c, r)
                mergeRep = null
            },
            onCancel = { mergeRep = null }
        )
    }
}

@Composable
private fun ScriptDialog(agent: Agent, serverUrl: String, onDismiss: () -> Unit) {
    val script = remember(agent.id, serverUrl) {
        AgentScriptGenerator.generate(agent, serverUrl)
    }
    val clipboard = LocalClipboardManager.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Agent-Script: ${agent.name}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Auf dem autorisierten Host speichern (z. B. trpriv-agent.py) und starten: " +
                        "python3 trpriv-agent.py",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    script,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    lineHeight = 13.sp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp)
                        .verticalScroll(rememberScrollState())
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { clipboard.setText(AnnotatedString(script)) }) {
                Text("Kopieren")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Schließen") }
        }
    )
}

@Composable
private fun TaskDialog(
    agent: Agent,
    campaigns: List<Campaign>,
    onQueue: (AgentTask) -> Unit,
    onCancel: () -> Unit
) {
    var campaign by remember { mutableStateOf<Campaign?>(null) }
    var target by remember { mutableStateOf<Target?>(null) }
    var ports by remember { mutableStateOf(Target.DEFAULT_PORTS) }
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text("Task für ${agent.name}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CampaignPicker(campaigns, campaign, allowNone = false) {
                    campaign = it
                    target = null
                }
                campaign?.let { c ->
                    if (c.targets.isEmpty()) {
                        Text(
                            "Engagement hat keine Ziele.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    } else {
                        c.targets.forEach { t ->
                            OutlinedButton(
                                onClick = {
                                    target = t
                                    ports = t.ports
                                },
                                modifier = Modifier.fillMaxWidth(),
                                colors = if (target?.id == t.id) {
                                    ButtonDefaults.outlinedButtonColors(
                                        containerColor = MaterialTheme.colorScheme.primaryContainer
                                    )
                                } else {
                                    ButtonDefaults.outlinedButtonColors()
                                }
                            ) {
                                Text(
                                    t.host.ifBlank { "—" } + "  (${t.ports})",
                                    textAlign = TextAlign.Start
                                )
                            }
                        }
                    }
                }
                OutlinedTextField(
                    value = ports,
                    onValueChange = { ports = it },
                    label = { Text("Ports") },
                    singleLine = true
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = campaign != null && target != null && ports.isNotBlank(),
                onClick = {
                    val c = campaign
                    val t = target
                    if (c != null && t != null) {
                        onQueue(
                            AgentTask(
                                taskId = UUID.randomUUID().toString(),
                                campaignId = c.id,
                                targetId = t.id,
                                host = t.host,
                                ports = ports,
                                createdAt = System.currentTimeMillis()
                            )
                        )
                    }
                }
            ) { Text("Zuweisen") }
        },
        dismissButton = {
            TextButton(onClick = onCancel) { Text("Abbrechen") }
        }
    )
}

@Composable
private fun MergeDialog(
    report: AgentReport,
    campaigns: List<Campaign>,
    onMerge: (Campaign) -> Unit,
    onCancel: () -> Unit
) {
    var campaign by remember { mutableStateOf<Campaign?>(null) }
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text("Ergebnis übernehmen") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Scan-Ergebnis ${report.host} (${report.openPorts.size} Ports) wird als " +
                        "Recon-Ergebnis ins Engagement übernommen (inkl. Finding-Analyse).",
                    style = MaterialTheme.typography.bodySmall
                )
                CampaignPicker(campaigns, campaign, allowNone = false) { campaign = it }
            }
        },
        confirmButton = {
            TextButton(
                enabled = campaign != null,
                onClick = { campaign?.let { onMerge(it) } }
            ) { Text("Übernehmen") }
        },
        dismissButton = {
            TextButton(onClick = onCancel) { Text("Abbrechen") }
        }
    )
}
