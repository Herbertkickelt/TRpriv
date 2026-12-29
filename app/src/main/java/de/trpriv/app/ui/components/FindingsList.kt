package de.trpriv.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity

fun sevColor(s: Severity): Color = when (s) {
    Severity.CRITICAL -> Color(0xFFFF1744)
    Severity.HIGH -> Color(0xFFFF5252)
    Severity.MEDIUM -> Color(0xFFFFB300)
    Severity.LOW -> Color(0xFF4DD0E1)
    Severity.INFO -> Color(0xFF9E9E9E)
}

@Composable
fun SevChip(severity: Severity) {
    Surface(color = sevColor(severity), shape = MaterialTheme.shapes.small) {
        Text(
            severity.name,
            Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
            style = MaterialTheme.typography.labelSmall,
            color = Color(0xFF101014)
        )
    }
}

@Composable
fun FindingRow(f: Finding) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                SevChip(f.severity)
                Spacer(Modifier.width(8.dp))
                Text(f.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
            }
            Text(
                f.target,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (f.description.isNotBlank()) {
                Text(f.description, style = MaterialTheme.typography.bodySmall)
            }
            if (f.evidence.isNotBlank()) {
                Text(
                    "Evidence: ${f.evidence}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (f.recommendation.isNotBlank()) {
                Text("→ ${f.recommendation}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
