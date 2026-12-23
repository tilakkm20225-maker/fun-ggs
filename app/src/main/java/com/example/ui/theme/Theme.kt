package com.example.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class SentinelSemanticColors(
    val cyan: Color,
    val cyanContainer: Color,
    val emerald: Color,
    val emeraldContainer: Color,
    val amber: Color,
    val amberContainer: Color,
    val crimson: Color,
    val crimsonContainer: Color,
    val border: Color,
    val borderSubtle: Color,
    val surfaceElevated: Color,
    val chartGrid: Color,
)

private val DarkSemantic = SentinelSemanticColors(
    cyan = SignalCyan,
    cyanContainer = SignalCyanMuted,
    emerald = VerifiedEmerald,
    emeraldContainer = VerifiedEmeraldMuted,
    amber = AmberAlert,
    amberContainer = AmberAlertMuted,
    crimson = CrimsonBreach,
    crimsonContainer = CrimsonBreachMuted,
    border = ObsidianOutline,
    borderSubtle = ObsidianOutlineSubtle,
    surfaceElevated = ObsidianContainerHigh,
    chartGrid = Color(0xFF1A263A),
)

private val LightSemantic = SentinelSemanticColors(
    cyan = LightCyan,
    cyanContainer = Color(0xFFD6F1F8),
    emerald = LightEmerald,
    emeraldContainer = Color(0xFFD1F3E6),
    amber = LightAmber,
    amberContainer = Color(0xFFFEF0D1),
    crimson = LightCrimson,
    crimsonContainer = Color(0xFFFCE0E6),
    border = LightOutline,
    borderSubtle = Color(0xFFDDE6F2),
    surfaceElevated = LightContainerHigh,
    chartGrid = Color(0xFFD3DFEE),
)

val LocalSentinelColors = staticCompositionLocalOf { DarkSemantic }

private val DarkColorScheme = darkColorScheme(
    primary = SignalCyan,
    onPrimary = OnSignalCyan,
    primaryContainer = SignalCyanMuted,
    onPrimaryContainer = CoolWhite,
    secondary = VerifiedEmerald,
    onSecondary = OnVerifiedEmerald,
    secondaryContainer = VerifiedEmeraldMuted,
    onSecondaryContainer = CoolWhite,
    tertiary = AmberAlert,
    onTertiary = OnAmberAlert,
    tertiaryContainer = AmberAlertMuted,
    onTertiaryContainer = CoolWhite,
    error = CrimsonBreach,
    onError = OnCrimsonBreach,
    errorContainer = CrimsonBreachMuted,
    onErrorContainer = CoolWhite,
    background = ObsidianVoid,
    onBackground = CoolWhite,
    surface = ObsidianSurface,
    onSurface = CoolWhite,
    surfaceVariant = ObsidianContainer,
    onSurfaceVariant = SlateText,
    outline = ObsidianOutline,
    outlineVariant = ObsidianOutlineSubtle,
    surfaceContainerLowest = ObsidianVoid,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianContainer,
    surfaceContainerHigh = ObsidianContainerHigh,
    surfaceContainerHighest = Color(0xFF212F49),
)

private val LightColorScheme = lightColorScheme(
    primary = LightCyan,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD6F1F8),
    onPrimaryContainer = Color(0xFF042934),
    secondary = LightEmerald,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD1F3E6),
    onSecondaryContainer = Color(0xFF042F21),
    tertiary = LightAmber,
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFEF0D1),
    onTertiaryContainer = Color(0xFF331F00),
    error = LightCrimson,
    onError = Color.White,
    errorContainer = Color(0xFFFCE0E6),
    onErrorContainer = Color(0xFF3F0612),
    background = LightCanvas,
    onBackground = LightOnSurface,
    surface = LightSurface,
    onSurface = LightOnSurface,
    surfaceVariant = LightContainer,
    onSurfaceVariant = LightOnSurfaceVariant,
    outline = LightOutline,
    outlineVariant = Color(0xFFDDE6F2),
    surfaceContainerLowest = LightSurface,
    surfaceContainerLow = Color(0xFFF8FAFC),
    surfaceContainer = LightContainer,
    surfaceContainerHigh = LightContainerHigh,
    surfaceContainerHighest = Color(0xFFD2DDEC),
)

object SentinelThemeTokens {
    val colors: SentinelSemanticColors
        @Composable
        get() = LocalSentinelColors.current
}

@Composable
fun SentinelNetTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val semanticColors = if (darkTheme) DarkSemantic else LightSemantic

    CompositionLocalProvider(LocalSentinelColors provides semanticColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = SentinelTypography,
            content = content,
        )
    }
}
