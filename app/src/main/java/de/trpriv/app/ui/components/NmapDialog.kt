package de.trpriv.app.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.nmap.NmapCommandBuilder
import de.trpriv.app.core.nmap.NmapOutputParser
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Target

@Composable
fun NmapDialog(
    target: Target,
    campaign: Campaign,
    vm: AppViewModel,
    onDismiss: () -> Unit
) {
    var output by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    val command = remember(target.id, target.host, target.ports) {
        NmapCommandBuilder.build(target.host, target.ports)
    }
    val clipboard = LocalClipboardManager.current

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("nmap: ${target.host}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "1. Befehl in Termux ausführen (nmap via «pkg install nmap»):",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    command,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { clipboard.setText(AnnotatedString(command)) }
                )
                TextButton(onClick = { clipboard.setText(AnnotatedString(command)) }) {
                    Text("Befehl kopieren")
                }
                HorizontalDivider()
                Text("2. nmap-Output hier einfügen:", style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(
                    value = output,
                    onValueChange = { output = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp),
                    placeholder = { Text("PORT      STATE SERVICE VERSION …") }
                )
                if (error.isNotBlank()) {
                    Text(
                        error,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val result = NmapOutputParser.parse(target.id, target.host, output)
                    if (result.ports.isEmpty()) {
                        error = "Keine Port-Zeilen erkannt (Format -oN, Zeilen wie «22/tcp open ssh …»)."
                    } else {
                        vm.mergeScanResult(
                            campaign,
                            result,
                            listOf("nmap-Output eingelesen: ${result.ports.size} Ports für ${target.host}")
                        )
                        onDismiss()
                    }
                },
                enabled = output.isNotBlank()
            ) { Text("Einlesen") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Schließen") }
        }
    )
}
