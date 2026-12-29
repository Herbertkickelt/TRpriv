package de.trpriv.app.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import de.trpriv.app.data.Campaign

@Composable
fun CampaignPicker(
    campaigns: List<Campaign>,
    selected: Campaign?,
    allowNone: Boolean = true,
    onSelect: (Campaign?) -> Unit
) {
    var open by remember { mutableStateOf(false) }

    OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
        Text(
            selected?.let { "Engagement: ${it.name.ifBlank { "(ohne Namen)" }}" }
                ?: if (allowNone) "Kein Engagement gewählt" else "Engagement wählen …"
        )
    }

    if (open) {
        AlertDialog(
            onDismissRequest = { open = false },
            title = { Text("Engagement wählen") },
            text = {
                Column(
                    Modifier
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    if (allowNone) {
                        TextButton(
                            onClick = {
                                onSelect(null)
                                open = false
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("— Kein Engagement —", textAlign = TextAlign.Start) }
                    }
                    campaigns.forEach { c ->
                        TextButton(
                            onClick = {
                                onSelect(c)
                                open = false
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text(c.name.ifBlank { "(ohne Namen)" }, textAlign = TextAlign.Start) }
                    }
                    if (campaigns.isEmpty()) {
                        Text(
                            "Noch keine Engagements angelegt.",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(8.dp)
                        )
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { open = false }) { Text("Abbrechen") }
            }
        )
    }
}
