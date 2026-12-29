package de.trpriv.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import de.trpriv.app.core.report.Cvss31

/** CVSS-3.1-Dialog: alle Base-Metriken wählbar, Score + Vektor live. */
@Composable
fun CvssDialog(
    initial: Cvss31.Metrics,
    onDismiss: () -> Unit,
    onSave: (Cvss31.Metrics, Double, String) -> Unit
) {
    var m by remember { mutableStateOf(initial) }
    val score = Cvss31.score(m)
    val vector = Cvss31.vector(m)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("CVSS 3.1 berechnen") },
        text = {
            Column(
                Modifier
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                MetricRow("Angriffsvektor (AV)", Cvss31.AV.entries, m.av) { m = m.copy(av = it) }
                MetricRow("Angriffskomplexität (AC)", Cvss31.AC.entries, m.ac) { m = m.copy(ac = it) }
                MetricRow("Privilegien (PR)", Cvss31.PR.entries, m.pr) { m = m.copy(pr = it) }
                MetricRow("Nutzerinteraktion (UI)", Cvss31.UI.entries, m.ui) { m = m.copy(ui = it) }
                MetricRow("Scope (S)", Cvss31.SCOPE.entries, m.scope) { m = m.copy(scope = it) }
                MetricRow("Vertraulichkeit (C)", Cvss31.CIA.entries, m.c) { m = m.copy(c = it) }
                MetricRow("Integrität (I)", Cvss31.CIA.entries, m.i) { m = m.copy(i = it) }
                MetricRow("Verfügbarkeit (A)", Cvss31.CIA.entries, m.a) { m = m.copy(a = it) }

                Spacer(Modifier.width(4.dp))
                Text(
                    "Score: ${"%.1f".format(score)} · ${Cvss31.severityOf(score).name}",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    vector,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(m, score, vector) }) { Text("Übernehmen") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Abbrechen") }
        }
    )
}

@Composable
private fun <T> MetricRow(
    label: String,
    options: List<T>,
    selected: T,
    onSelect: (T) -> Unit
) {
    Column {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            options.forEach { opt ->
                val isSelected = opt == selected
                OutlinedButton(
                    onClick = { onSelect(opt) },
                    colors = if (isSelected) {
                        ButtonDefaults.outlinedButtonColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        )
                    } else {
                        ButtonDefaults.outlinedButtonColors()
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.fillMaxWidth().weight(1f)
                ) {
                    Text(
                        short(opt),
                        fontSize = 10.sp,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

private fun <T> short(opt: T): String = when (opt) {
    is Cvss31.AV -> opt.name.first().toString() + " · " + opt.label
    is Cvss31.AC -> opt.name.first().toString() + " · " + opt.label
    is Cvss31.PR -> opt.name.first().toString() + " · " + opt.label
    is Cvss31.UI -> opt.name.first().toString() + " · " + opt.label
    is Cvss31.SCOPE -> (if (opt == Cvss31.SCOPE.CHANGED) "C" else "U") + " · " + opt.label
    is Cvss31.CIA -> opt.name.first().toString() + " · " + opt.label
    else -> opt.toString()
}
