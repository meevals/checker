package dev.meevals.checker.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import dev.meevals.checker.core.evidence.FindingStatus

/**
 * Android 16 Material 3 Expressive — Monochrome Tonal Dark palette.
 * Uses soft tonal surface elevation instead of harsh borders.
 */
object MonoPalette {
    val Surface = Color(0xFF0F0F11)
    val SurfaceLow = Color(0xFF17171A)
    val SurfaceContainer = Color(0xFF1D1D21)
    val SurfaceHigh = Color(0xFF27272C)
    val SurfaceHighest = Color(0xFF333339)

    val Primary = Color(0xFFF4F4F5)
    val OnPrimary = Color(0xFF121214)
    val PrimaryContainer = Color(0xFF2E2E35)
    val OnPrimaryContainer = Color(0xFFFAFAFA)

    val SecondaryContainer = Color(0xFF2C2C32)
    val OnSecondaryContainer = Color(0xFFF4F4F5)

    val TextPrimary = Color(0xFFFAFAFA)
    val TextSecondary = Color(0xFFB4B4BC)
    val TextMuted = Color(0xFF8A8A94)
    val Outline = Color(0xFF3A3A42)
    val OutlineSubtle = Color(0xFF26262C)

    // Backwards-compatible aliases
    val Black = Surface
    val Card = SurfaceContainer
    val CardElevated = SurfaceHigh
    val Border = OutlineSubtle
    val BorderSubtle = Outline
    val White = Primary
}

private val ExpressiveMonoDarkScheme = darkColorScheme(
    primary = MonoPalette.Primary,
    onPrimary = MonoPalette.OnPrimary,
    primaryContainer = MonoPalette.PrimaryContainer,
    onPrimaryContainer = MonoPalette.OnPrimaryContainer,
    secondary = MonoPalette.TextSecondary,
    onSecondary = MonoPalette.OnPrimary,
    secondaryContainer = MonoPalette.SecondaryContainer,
    onSecondaryContainer = MonoPalette.OnSecondaryContainer,
    background = MonoPalette.Surface,
    onBackground = MonoPalette.TextPrimary,
    surface = MonoPalette.Surface,
    onSurface = MonoPalette.TextPrimary,
    surfaceVariant = MonoPalette.SurfaceHigh,
    onSurfaceVariant = MonoPalette.TextSecondary,
    outline = MonoPalette.Outline,
    outlineVariant = MonoPalette.OutlineSubtle,
)

object StatusColors {
    val Danger = Color(0xFFFFB4AB)
    val DangerAccent = Color(0xFFEF4444)
    val DangerContainer = Color(0xFF561D22)
    val OnDangerContainer = Color(0xFFFFDAD6)

    val Warning = Color(0xFFFFDFA0)
    val WarningAccent = Color(0xFFF59E0B)
    val WarningContainer = Color(0xFF47330B)
    val OnWarningContainer = Color(0xFFFFDFA0)

    val Clean = Color(0xFF9EF2BE)
    val CleanAccent = Color(0xFF22C55E)
    val CleanContainer = Color(0xFF143D28)
    val OnCleanContainer = Color(0xFF9EF2BE)

    val Unsupported = Color(0xFF8A8A94)
    val Error = Danger

    fun forStatus(status: FindingStatus): Color = when (status) {
        FindingStatus.DANGER, FindingStatus.ERROR -> DangerAccent
        FindingStatus.WARNING -> WarningAccent
        FindingStatus.CLEAN -> CleanAccent
        FindingStatus.UNSUPPORTED -> Unsupported
    }

    fun containerFor(status: FindingStatus): Color = when (status) {
        FindingStatus.DANGER, FindingStatus.ERROR -> DangerContainer
        FindingStatus.WARNING -> WarningContainer
        FindingStatus.CLEAN -> CleanContainer
        FindingStatus.UNSUPPORTED -> MonoPalette.SurfaceHigh
    }

    fun onContainerFor(status: FindingStatus): Color = when (status) {
        FindingStatus.DANGER, FindingStatus.ERROR -> OnDangerContainer
        FindingStatus.WARNING -> OnWarningContainer
        FindingStatus.CLEAN -> OnCleanContainer
        FindingStatus.UNSUPPORTED -> MonoPalette.TextSecondary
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
        colorScheme = ExpressiveMonoDarkScheme,
        content = content,
    )
}
