package de.trpriv.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.BuildConfig
import de.trpriv.app.data.Authorization
import de.trpriv.app.data.AuthorizationLock
import de.trpriv.app.data.Target
import java.util.UUID

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CampaignEditScreen(
    vm: AppViewModel,
    id: String,
    onDone: () -> Unit,
    onCancel: () -> Unit
) {
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    val loaded = id == "new" || campaigns.any { it.id == id }
    if (!loaded) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { Text("Lade …") }
        return
    }

    var draft by remember(id, loaded) {
        mutableStateOf(campaigns.firstOrNull { it.id == id } ?: vm.newCampaign())
    }

    fun updateTarget(index: Int, transform: (Target) -> Unit) {
        draft = draft.copy(
            targets = draft.targets.mapIndexed { i, t ->
                if (i == index) t.also(transform).copy() else t
            }
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (id == "new") "Neues Engagement" else "Engagement bearbeiten") },
                navigationIcon = {
                    IconButton(onClick = onCancel) {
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Engagement", style = MaterialTheme.typography.titleLarge)
            OutlinedTextField(
                value = draft.name,
                onValueChange = { draft = draft.copy(name = it) },
                label = { Text("Name") },
                modifier = Modifier.fillMaxWidth(), singleLine = true
            )
            OutlinedTextField(
                value = draft.client,
                onValueChange = { draft = draft.copy(client = it) },
                label = { Text("Auftraggeber") },
                modifier = Modifier.fillMaxWidth(), singleLine = true
            )

            HorizontalDivider()
            Text("Ziele (Scope)", style = MaterialTheme.typography.titleMedium)

            draft.targets.forEachIndexed { index, t ->
                OutlinedCard(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                "Ziel ${index + 1}",
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = {
                                draft = draft.copy(
                                    targets = draft.targets.filterIndexed { i, _ -> i != index }
                                )
                            }) {
                                Icon(Icons.Filled.Delete, contentDescription = "Ziel entfernen")
                            }
                        }
                        OutlinedTextField(
                            value = t.host,
                            onValueChange = { updateTarget(index) { tgt -> tgt.host = it } },
                            label = { Text("Host / IP") },
                            modifier = Modifier.fillMaxWidth(), singleLine = true
                        )
                        OutlinedTextField(
                            value = t.ports,
                            onValueChange = { updateTarget(index) { tgt -> tgt.ports = it } },
                            label = { Text("Ports (leer = Top-Ports; z. B. 22,80,443 oder 1-1024)") },
                            modifier = Modifier.fillMaxWidth(), singleLine = true
                        )
                        OutlinedTextField(
                            value = t.label,
                            onValueChange = { updateTarget(index) { tgt -> tgt.label = it } },
                            label = { Text("Notiz") },
                            modifier = Modifier.fillMaxWidth(), singleLine = true
                        )
                    }
                }
            }

            OutlinedButton(
                onClick = {
                    draft = draft.copy(
                        targets = draft.targets + Target(id = UUID.randomUUID().toString())
                    )
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("+ Ziel hinzufügen") }

            if (AuthorizationLock.ENABLED) {
                HorizontalDivider()
                Text("Autorisierung (Authorization-Lock)", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Aktive Scans laufen nur mit dokumentierter, zeitlich gültiger Freigabe.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = draft.authorization.authorizedBy,
                    onValueChange = {
                        draft = draft.copy(
                            authorization = draft.authorization.also { a -> a.authorizedBy = it }
                        )
                    },
                    label = { Text("Autorisiert durch (Name/Rolle)") },
                    modifier = Modifier.fillMaxWidth(), singleLine = true
                )
                OutlinedTextField(
                    value = draft.authorization.authorizationRef,
                    onValueChange = {
                        draft = draft.copy(
                            authorization = draft.authorization.also { a -> a.authorizationRef = it }
                        )
                    },
                    label = { Text("Referenz (Vertrag / Freigabe-Doc)") },
                    modifier = Modifier.fillMaxWidth(), singleLine = true
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = draft.authorization.validFrom,
                        onValueChange = {
                            draft = draft.copy(
                                authorization = draft.authorization.also { a -> a.validFrom = it }
                            )
                        },
                        label = { Text("Gültig ab") },
                        modifier = Modifier.weight(1f), singleLine = true
                    )
                    OutlinedTextField(
                        value = draft.authorization.validUntil,
                        onValueChange = {
                            draft = draft.copy(
                                authorization = draft.authorization.also { a -> a.validUntil = it }
                            )
                        },
                        label = { Text("Gültig bis") },
                        modifier = Modifier.weight(1f), singleLine = true
                    )
                }
                Text(
                    "Datumsformat JJJJ-MM-TT; leer = zeitlich unbegrenzt.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = draft.authorization.rulesOfEngagement.joinToString("\n"),
                    onValueChange = { text ->
                        draft = draft.copy(
                            authorization = draft.authorization.also {
                                it.rulesOfEngagement = text.lines().filter { l -> l.isNotBlank() }
                            }
                        )
                    },
                    label = { Text("Rules of Engagement (eine pro Zeile)") },
                    modifier = Modifier.fillMaxWidth(), minLines = 2
                )

                val authOk = draft.authorization.isActive()
                val devAuth = draft.authorization.isDevTest()
                Text(
                    when {
                        devAuth -> "DEV-TEST-Freigabe aktiv (Dev/Selbsttest) – keine echte Freigabe."
                        authOk -> "Freigabe aktiv – aktive Scans erlaubt."
                        else -> "Keine aktive Freigabe – aktive Scans blockiert."
                    },
                    color = when {
                        devAuth -> Color(0xFFFFB300)
                        authOk -> Color(0xFF81C784)
                        else -> MaterialTheme.colorScheme.error
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
                if (BuildConfig.DEBUG) {
                    OutlinedButton(
                        onClick = { draft = draft.copy(authorization = Authorization.devTest()) },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Dev-Freigabe eintragen (nur Debug-Build)") }
                }
            }

            HorizontalDivider()
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        vm.save(draft)
                        onDone()
                    },
                    modifier = Modifier.weight(1f),
                    enabled = draft.name.isNotBlank()
                ) { Text("Speichern") }
                OutlinedButton(
                    onClick = onCancel,
                    modifier = Modifier.weight(1f)
                ) { Text("Abbrechen") }
            }
        }
    }
}
