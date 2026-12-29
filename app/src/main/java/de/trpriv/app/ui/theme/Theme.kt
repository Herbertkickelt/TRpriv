package de.trpriv.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val TeamRed = Color(0xFFE53935)
private val Amber = Color(0xFFFFB300)
private val Cyan = Color(0xFF4DD0E1)

private val DarkColors = darkColorScheme(
    primary = TeamRed,
    onPrimary = Color(0xFF14100F),
    secondary = Amber,
    onSecondary = Color(0xFF14100F),
    tertiary = Cyan,
    onTertiary = Color(0xFF14100F),
    background = Color(0xFF101014),
    onBackground = Color(0xFFE8E3E3),
    surface = Color(0xFF16161C),
    onSurface = Color(0xFFE8E3E3),
    surfaceVariant = Color(0xFF212129),
    onSurfaceVariant = Color(0xFFBDB6B6),
    error = Color(0xFFFF5252)
)

/** Team-Red-Look: immer dunkles Theme. */
@Composable
fun TRprivTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = DarkColors, content = content)
}
