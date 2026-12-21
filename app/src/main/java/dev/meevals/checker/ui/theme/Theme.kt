package dev.meevals.checker.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import dev.meevals.checker.core.evidence.FindingStatus

object MonoPalette {
    val Black = Color(0xFF000000)
    val Card = Color(0xFF0F0F12)
    val CardElevated = Color(0xFF16161B)
    val Border = Color(0xFF1E1E24)
    val BorderSubtle = Color(0xFF24242C)
    val White = Color(0xFFFFFFFF)
    val TextPrimary = Color(0xFFFAFAFA)
    val TextSecondary = Color(0xFFA1A1AA)
    val TextMuted = Color(0xFF71717A)
}

private val MonochromeDarkColors = darkColorScheme(
    primary = MonoPalette.White,
    onPrimary = MonoPalette.Black,
    primaryContainer = MonoPalette.CardElevated,
    onPrimaryContainer = MonoPalette.White,
    secondary = MonoPalette.TextSecondary,
    onSecondary = MonoPalette.Black,
    secondaryContainer = MonoPalette.CardElevated,
    onSecondaryContainer = MonoPalette.TextPrimary,
    background = MonoPalette.Black,
    onBackground = MonoPalette.TextPrimary,
    surface = MonoPalette.Card,
    onSurface = MonoPalette.TextPrimary,
    surfaceVariant = MonoPalette.CardElevated,
    onSurfaceVariant = MonoPalette.TextSecondary,
    outline = MonoPalette.Border,
    outlineVariant = MonoPalette.BorderSubtle,
)

object StatusColors {
    val Danger = Color(0xFFEF4444)
    val Warning = Color(0xFFF59E0B)
    val Clean = Color(0xFF22C55E)
    val Unsupported = Color(0xFF71717A)
    val Error = Color(0xFFEF4444)

    fun forStatus(status: FindingStatus): Color = when (status) {
        FindingStatus.DANGER -> Danger
        FindingStatus.WARNING -> Warning
        FindingStatus.CLEAN -> Clean
        FindingStatus.UNSUPPORTED -> Unsupported
        FindingStatus.ERROR -> Error
    }

    fun labelRu(status: FindingStatus): String = when (status) {
        FindingStatus.DANGER -> "Критично"
        FindingStatus.WARNING -> "Внимание"
        FindingStatus.CLEAN -> "Чисто"
        FindingStatus.UNSUPPORTED -> "Частично"
        FindingStatus.ERROR -> "Ошибка"
    }
}

@Composable
fun CheckerTheme(
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = MonochromeDarkColors,
        content = content,
    )
}
