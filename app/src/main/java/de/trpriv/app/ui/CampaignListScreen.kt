package de.trpriv.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Create
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.CampaignStatus
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val df = SimpleDateFormat("dd.MM.yyyy", Locale.GERMANY)

private fun statusLabel(c: Campaign): String = when (c.status) {
    CampaignStatus.ACTIVE.name -> "Aktiv"
    CampaignStatus.REPORTED.name -> "Berichtet"
    else -> "Entwurf"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CampaignListScreen(
    vm: AppViewModel,
    onNew: () -> Unit,
    onOpen: (String) -> Unit,
    onEdit: (String) -> Unit,
    onTools: () -> Unit
) {
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    var deleteId by rememberSaveable { mutableStateOf<String?>(null) }

    // Backup/Restore: SAF-Dialoge + Status-Meldung als Snackbar.
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) scope.launch {
            val message = runCatching { "Backup exportiert: ${vm.store.exportBackup(uri)} Kampagnen." }
                .getOrElse { "Export fehlgeschlagen: ${it.message ?: it.javaClass.simpleName}" }
            snackbar.showSnackbar(message)
        }
    }
    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) scope.launch {
            val message = runCatching { vm.store.importBackup(uri).toString() }
                .getOrElse { "Import fehlgeschlagen: ${it.message ?: it.javaClass.simpleName}" }
            snackbar.showSnackbar(message)
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text("TRpriv · Red-Team-Plattform") },
                actions = {
                    var menuOpen by rememberSaveable { mutableStateOf(false) }
                    IconButton(onClick = { menuOpen = true }) {
                        Icon(Icons.Filled.MoreVert, contentDescription = "Menü")
                    }
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text("Backup exportieren") },
                            onClick = {
                                menuOpen = false
                                exportLauncher.launch(
                                    "trpriv-backup-" +
                                        SimpleDateFormat("yyyyMMdd", Locale.GERMANY).format(Date()) + ".json"
                                )
                            }
                        )
                        DropdownMenuItem(
                            text = { Text("Backup importieren") },
                            onClick = {
                                menuOpen = false
                                importLauncher.launch(
                                    // manche Dateimanager melden .json als octet-stream/text/plain
                                    arrayOf("application/json", "application/octet-stream", "text/plain")
                                )
                            }
                        )
                    }
                    IconButton(onClick = onTools) {
                        Icon(Icons.Filled.Build, contentDescription = "Tools")
                    }
                }
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = onNew) {
                Icon(Icons.Filled.Add, contentDescription = "Neues Engagement")
            }
        }
    ) { padding ->
        if (campaigns.isEmpty()) {
            Box(
                Modifier.fillMaxSize().padding(padding).padding(32.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "Noch kein Engagement.\nMit + ein Red-Team-Engagement anlegen." +
                        if (AuthorizationLock.ENABLED) {
                            "\n\nHinweis: Aktive Scans erfordern eine dokumentierte Freigabe (Authorization-Lock)."
                        } else "",
                    textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(campaigns, key = { it.id }) { c ->
                    Card(
                        Modifier.fillMaxWidth().clickable { onOpen(c.id) }
                    ) {
                        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    c.name.ifBlank { "(ohne Namen)" },
                                    style = MaterialTheme.typography.titleMedium
                                )
                                if (c.client.isNotBlank()) {
                                    Text(
                                        c.client,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (AuthorizationLock.ENABLED && !c.authorization.isActive()) {
                                        Icon(
                                            Icons.Filled.Lock, contentDescription = null,
                                            modifier = Modifier.size(14.dp),
                                            tint = MaterialTheme.colorScheme.secondary
                                        )
                                        Spacer(Modifier.size(4.dp))
                                    }
                                    Text(
                                        "${statusLabel(c)} · ${df.format(Date(c.createdAt))} · ${c.findings.size} Findings",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            IconButton(onClick = { onEdit(c.id) }) {
                                Icon(Icons.Filled.Create, contentDescription = "Bearbeiten")
                            }
                            IconButton(onClick = { deleteId = c.id }) {
                                Icon(Icons.Filled.Delete, contentDescription = "Löschen")
                            }
                        }
                    }
                }
            }
        }
    }

    deleteId?.let { id ->
        AlertDialog(
            onDismissRequest = { deleteId = null },
            title = { Text("Engagement löschen?") },
            text = { Text("Alle Daten (Ziele, Scans, Feststellungen) werden gelöscht.") },
            confirmButton = {
                TextButton(onClick = {
                    vm.delete(id)
                    deleteId = null
                }) { Text("Löschen") }
            },
            dismissButton = {
                TextButton(onClick = { deleteId = null }) { Text("Abbrechen") }
            }
        )
    }
}
