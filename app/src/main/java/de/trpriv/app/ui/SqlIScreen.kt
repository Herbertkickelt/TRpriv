package de.trpriv.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
import de.trpriv.app.core.sqli.SqlInjectionTester
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Finding
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.FindingRow
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SqlIScreen(vm: AppViewModel, onBack: () -> Unit) {
    val tester = remember { SqlInjectionTester() }
    val scope = rememberCoroutineScope()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()

    var url by remember { mutableStateOf("") }
    var headers by remember { mutableStateOf("") }
    var running by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf<List<String>>(emptyList()) }
    var results by remember { mutableStateOf<List<SqlInjectionTester.SqlFinding>>(emptyList()) }
    var campaign by remember { mutableStateOf<Campaign?>(null) }
    var msg by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("SQL-Injection-Test") },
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
                "Heuristischer SQLi-Detektor (fehler-/booles-/zeitbasiert) – nur Detektion " +
                    "mit Evidence, keine Datenextraktion. Nur gegen autorisierte Ziele.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            OutlinedTextField(
                value = url,
                onValueChange = { url = it },
                label = { Text("URL mit GET-Parametern") },
                placeholder = { Text("http://ziel.example/?id=1&seite=2") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = headers,
                onValueChange = { headers = it },
                label = { Text("Header (optional, «K: V» pro Zeile)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2
            )
            CampaignPicker(campaigns, campaign) { campaign = it }
            Button(
                onClick = {
                    running = true
                    log = emptyList()
                    results = emptyList()
                    msg = ""
                    scope.launch {
                        results = tester.test(url, parseHeaders(headers)) { line ->
                            log = (log + line).takeLast(300)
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
                    Text("Test läuft …")
                } else {
                    Icon(Icons.Filled.PlayArrow, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Testen")
                }
            }
            if (log.isNotEmpty()) {
                Text("Ablauf:", style = MaterialTheme.typography.titleSmall)
                log.takeLast(60).forEach { line ->
                    Text(
                        line,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
            if (results.isNotEmpty()) {
                Text(
                    "Fundstellen (${results.size})",
                    style = MaterialTheme.typography.titleMedium
                )
                val mapped = tester.toFindings(results)
                mapped.forEach { f: Finding -> FindingRow(f) }
                Button(
                    onClick = {
                        campaign?.let { c ->
                            vm.addFindings(c, mapped)
                            msg = "${mapped.size} Findings in «${c.name}» gespeichert."
                        }
                    },
                    enabled = campaign != null,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("In Engagement speichern") }
                if (msg.isNotBlank()) {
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

private fun parseHeaders(text: String): Map<String, String> = text.lines()
    .filter { it.contains(":") }
    .map { it.substringBefore(":").trim() to it.substringAfter(":").trim() }
    .filter { (k, v) -> k.isNotBlank() && v.isNotBlank() }
    .toMap()
