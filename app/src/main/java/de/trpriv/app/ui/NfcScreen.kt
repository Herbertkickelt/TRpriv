package de.trpriv.app.ui

import android.nfc.NfcAdapter
import android.nfc.tech.Ndef
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.nfc.NfcEmulationStore
import de.trpriv.app.data.NfcTag
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * NFC: Tags erfassen (UID, Tech, NDEF) und datenseitig imitieren (HCE).
 * Grenze der öffentlichen Android-API: UID-Klonen ist nicht möglich –
 * die Emulation bedient die APDU-/Datenebene (ISO-DEP, eigener AID).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NfcScreen(vm: AppViewModel, onBack: () -> Unit) {
    val context = LocalContext.current
    val tags by vm.nfcStore.tags.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var emulatingUid by remember { mutableStateOf(NfcEmulationStore.activeUidHex) }
    val df = remember { SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.GERMANY) }

    val adapter = remember { NfcAdapter.getDefaultAdapter(context) }
    val nfcOk = adapter != null
    val nfcOn = adapter?.isEnabled == true

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("NFC") },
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
                when {
                    !nfcOk -> "Dieses Gerät hat kein NFC."
                    !nfcOn -> "NFC ist ausgeschaltet – in den Systemeinstellungen aktivieren."
                    else -> "NFC aktiv: Tag an die Rückseite halten – er wird automatisch erfasst (UID, Tech, NDEF)."
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (nfcOk && nfcOn) MaterialTheme.colorScheme.onSurfaceVariant
                else MaterialTheme.colorScheme.error
            )
            Text(
                "Emulation: HCE (Host Card Emulation) imitiert die APDU-/Datenebene eines " +
                    "gespeicherten Tags (eigener AID F222222222). Die UID selbst kann über die " +
                    "öffentliche Android-API auf den meisten Geräten nicht gefälscht werden – " +
                    "für UID-Klonen wären Hardware-Proxys nötig.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            HorizontalDividerInstance()

            Text("Erfasste Tags (${tags.size})", style = MaterialTheme.typography.titleMedium)
            if (tags.isEmpty()) {
                Text(
                    "Noch keine Tags erfasst.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(tags, key = { it.id }) { t ->
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            "UID ${t.uid}",
                                            style = MaterialTheme.typography.titleSmall,
                                            fontFamily = FontFamily.Monospace
                                        )
                                        Text(
                                            "${df.format(Date(t.timestamp))} · ${t.techs.take(80)}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    IconButton(onClick = { scope.launch { vm.nfcStore.delete(t.id) } }) {
                                        Icon(Icons.Filled.Delete, contentDescription = "Löschen")
                                    }
                                }
                                if (t.ndefText.isNotBlank()) {
                                    Text(
                                        "NDEF: ${t.ndefText.take(150)}",
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (emulatingUid == t.uid) {
                                        OutlinedButton(onClick = {
                                            NfcEmulationStore.clear()
                                            emulatingUid = ""
                                        }) {
                                            Icon(Icons.Filled.Close, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Emulation stoppen")
                                        }
                                    } else {
                                        Button(onClick = {
                                            NfcEmulationStore.activeUidHex = t.uid
                                            NfcEmulationStore.activeNdefText = t.ndefText
                                            emulatingUid = t.uid
                                        }) {
                                            Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Imitieren (HCE)")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (emulatingUid.isNotBlank()) {
                Card(
                    Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF332A10))
                ) {
                    Column(Modifier.padding(12.dp)) {
                        Text(
                            "Emulation aktiv: UID $emulatingUid",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            "Ein anderes NFC-Gerät liest beim Anhalten den AID F222222222 und " +
                                "erhält die gespeicherten Tag-Bytes zurück.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun HorizontalDividerInstance() {
    androidx.compose.material3.HorizontalDivider()
}
