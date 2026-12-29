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
import androidx.compose.material3.HorizontalDivider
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
import de.trpriv.app.core.web.CorsAuditor
import de.trpriv.app.core.web.XssReflectionTester
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Finding
import de.trpriv.app.ui.components.CampaignPicker
import de.trpriv.app.ui.components.FindingRow
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WebAuditScreen(vm: AppViewModel, onBack: () -> Unit) {
    val xssTester = remember { XssReflectionTester() }
    val corsAuditor = remember { CorsAuditor() }
    val scope = rememberCoroutineScope()
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()

    var xssUrl by remember { mutableStateOf("") }
    var corsUrl by remember { mutableStateOf("") }
    var headers by remember { mutableStateOf("") }
    var xssRunning by remember { mutableStateOf(false) }
    var corsRunning by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf<List<String>>(emptyList()) }
    var xssResults by remember { mutableStateOf<List<XssReflectionTester.XssFinding>>(emptyList()) }
    var corsResults by remember { mutableStateOf<List<CorsAuditor.CorsFinding>>(emptyList()) }
    var campaign by remember { mutableStateOf<Campaign?>(null) }
    var msg by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Web-Härte-Check") },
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
                "XSS-Reflexion (harmloser Marker, nie Ausführung), CORS-Fehlkonfiguration " +
                    "(Origin-Reflexion/Wildcard/null) und Cookie-Flags (HttpOnly/Secure/SameSite) " +
                    "– nur Detektion mit Evidence. Nur gegen autorisierte Ziele.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            OutlinedTextField(
                value = headers,
                onValueChange = { headers = it },
                label = { Text("Header (optional, «K: V» pro Zeile, für beide Prüfungen)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2
            )
            CampaignPicker(campaigns, campaign) { campaign = it }

            // ---------- Abschnitt 1: XSS-Reflexionstest ----------
            Text("XSS-Reflexionstest", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(
                value = xssUrl,
                onValueChange = { xssUrl = it },
                label = { Text("URL mit GET-Parametern") },
                placeholder = { Text("http://ziel.example/?q=suche&seite=1") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            Button(
                onClick = {
                    xssRunning = true
                    msg = ""
                    xssResults = emptyList()
                    log = emptyList()
                    scope.launch {
                        xssResults = xssTester.test(xssUrl, parseHeaders(headers)) { line ->
                            log = (log + line).takeLast(300)
                        }
                        xssRunning = false
                    }
                },
                enabled = xssUrl.isNotBlank() && !xssRunning,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (xssRunning) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                    Text("XSS-Test läuft …")
                } else {
                    Icon(Icons.Filled.PlayArrow, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("XSS-Test starten")
                }
            }

            HorizontalDivider()
            Text("CORS- & Cookie-Audit", style = MaterialTheme.typography.titleMedium)

            // ---------- Abschnitt 2: CORS/Cookie-Audit ----------
            OutlinedTextField(
                value = corsUrl,
                onValueChange = { corsUrl = it },
                label = { Text("URL") },
                placeholder = { Text("http://ziel.example/api") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            Button(
                onClick = {
                    corsRunning = true
                    msg = ""
                    corsResults = emptyList()
                    log = emptyList()
                    scope.launch {
                        corsResults = corsAuditor.audit(corsUrl, parseHeaders(headers)) { line ->
                            log = (log + line).takeLast(300)
                        }
                        corsRunning = false
                    }
                },
                enabled = corsUrl.isNotBlank() && !corsRunning,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (corsRunning) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                    Text("Audit läuft …")
                } else {
                    Icon(Icons.Filled.PlayArrow, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("CORS & Cookies prüfen")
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

            if (xssResults.isNotEmpty()) {
                val mappedXss: List<Finding> = xssTester.toFindings(xssResults)
                Text(
                    "Fundstellen – XSS (${mappedXss.size})",
                    style = MaterialTheme.typography.titleMedium
                )
                mappedXss.forEach { f: Finding -> FindingRow(f) }
                Button(
                    onClick = {
                        campaign?.let { c ->
                            vm.addFindings(c, mappedXss)
                            msg = "${mappedXss.size} XSS-Findings in «${c.name}» gespeichert."
                        }
                    },
                    enabled = campaign != null,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("XSS-Findings ins Engagement speichern") }
            }

            if (corsResults.isNotEmpty()) {
                val mappedCors: List<Finding> = corsAuditor.toFindings(corsResults)
                Text(
                    "Fundstellen – CORS & Cookies (${mappedCors.size})",
                    style = MaterialTheme.typography.titleMedium
                )
                mappedCors.forEach { f: Finding -> FindingRow(f) }
                Button(
                    onClick = {
                        campaign?.let { c ->
                            vm.addFindings(c, mappedCors)
                            msg = "${mappedCors.size} CORS-/Cookie-Findings in «${c.name}» gespeichert."
                        }
                    },
                    enabled = campaign != null,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("CORS-/Cookie-Findings ins Engagement speichern") }
            }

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

private fun parseHeaders(text: String): Map<String, String> = text.lines()
    .filter { it.contains(":") }
    .map { it.substringBefore(":").trim() to it.substringAfter(":").trim() }
    .filter { (k, v) -> k.isNotBlank() && v.isNotBlank() }
    .toMap()
