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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.web.DirectoryProbe
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Finding
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.FindingRow
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WebProbeScreen(vm: AppViewModel, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()

    var url by remember { mutableStateOf("") }
    var running by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf<List<String>>(emptyList()) }
    var findings by remember { mutableStateOf<List<Finding>>(emptyList()) }
    var campaign by remember { mutableStateOf<Campaign?>(null) }
    var msg by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Web-Sonden") },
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
            item {
                Text(
                    "GET-only-Sonden: robots.txt, sitemap.xml und eingebettete Wortliste " +
                        "sensibler Pfade (.git, .env, Backups, Admin-Flächen, Actuator …) " +
                        "inkl. Soft-404-Erkennung. Nur gegen autorisierte Ziele.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            item {
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("Basis-URL") },
                    placeholder = { Text("https://ziel.example/") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
            }
            item { CampaignPicker(campaigns, campaign) { campaign = it } }
            item {
                Button(
                    onClick = {
                        running = true
                        log = emptyList()
                        findings = emptyList()
                        msg = ""
                        scope.launch {
                            findings = DirectoryProbe.probe(url) { line ->
                                log = (log + line).takeLast(200)
                            }
                            running = false
                        }
                    },
                    enabled = url.isNotBlank() && !running,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (running) {
                        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                        Text("Sonden laufen …")
                    } else {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Sonden starten")
                    }
                }
            }
            if (log.isNotEmpty()) {
                item { Text("Ablauf:", style = MaterialTheme.typography.titleSmall) }
                items(log.takeLast(80)) { line ->
                    Text(
                        line,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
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
