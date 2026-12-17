package dev.protom.client.ui

import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.LocalRippleConfiguration
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.protom.client.R

/**
 * Exact design tokens from docs/design-tokens.json (v1.0.0) shared 1:1 with Desktop.
 */
object PmColor {
    val BgBase = Color(0xFF0A0A0A)
    val BgSunken = Color(0xFF060606)

    val SurfaceS1 = Color(0xFF111111)
    val SurfaceS2 = Color(0xFF161616)
    val SurfaceS3 = Color(0xFF1C1C1C)
    val SurfaceS4 = Color(0xFF232323)

    val LineSubtle = Color(0xFF1F1F1F)
    val LineDefault = Color(0xFF2A2A2A)
    val LineHighlight = Color(0xFF2E2E2E)
    val LineStrong = Color(0xFF3A3A3A)
    val LineHover = Color(0xFF4A4A4A)

    val TextPrimary = Color(0xFFF2F0EB)
    val TextSecondary = Color(0xFFA8A49C)
    val TextTertiary = Color(0xFF6E6B65)
    val TextDisabled = Color(0xFF45433F)
    val TextOnAccent = Color(0xFF0A0A0A)

    val AccentBase = Color(0xFFEAE3D2)
    val AccentHover = Color(0xFFF1EBDD)
    val AccentPressed = Color(0xFFDDD3BE)
    val AccentHighlight = Color(0xFFF7F3EA)
    val AccentEdge = Color(0xFFC2B89F)

    val StatusOk = Color(0xFFEAE3D2)
    val StatusWarning = Color(0xFFC29A55)
    val StatusDanger = Color(0xFFC4664F)
    val StatusDangerLine = Color(0xFF42261F)
    val StatusDangerHover = Color(0xFF201512)
    val StatusDangerPressed = Color(0xFF2B1B16)
    val StatusUnknown = Color(0xFF6E6B65)

    val Scrim = Color(0xB8000000)
}

object PmFont {
    val Sans = FontFamily(
        Font(R.font.inter_regular, FontWeight.Normal),
        Font(R.font.inter_medium, FontWeight.Medium),
        Font(R.font.inter_semibold, FontWeight.SemiBold),
    )
    val Mono = FontFamily(
        Font(R.font.jetbrains_mono_regular, FontWeight.Normal),
        Font(R.font.jetbrains_mono_medium, FontWeight.Medium),
    )
}

private val PmPlatformTextStyle = PlatformTextStyle(includeFontPadding = false)
private val PmLineHeightStyle = LineHeightStyle(
    alignment = LineHeightStyle.Alignment.Center,
    trim = LineHeightStyle.Trim.None,
)

private fun pmStyle(
    family: FontFamily,
    weight: FontWeight,
    sizeSp: Float,
    lineHeightSp: Float,
    trackingSp: Float = 0f,
    color: Color = PmColor.TextPrimary,
): TextStyle = TextStyle(
    fontFamily = family,
    fontWeight = weight,
    fontSize = sizeSp.sp,
    lineHeight = lineHeightSp.sp,
    letterSpacing = trackingSp.sp,
    color = color,
    platformStyle = PmPlatformTextStyle,
    lineHeightStyle = PmLineHeightStyle,
)

object PmType {
    val Wordmark = pmStyle(PmFont.Sans, FontWeight.SemiBold, 16f, 20f, -0.16f, PmColor.TextPrimary)
    val Title = pmStyle(PmFont.Sans, FontWeight.Medium, 20f, 26f, -0.20f, PmColor.TextPrimary)
    val Heading = pmStyle(PmFont.Sans, FontWeight.Medium, 15f, 20f, -0.075f, PmColor.TextPrimary)
    val State = pmStyle(PmFont.Sans, FontWeight.Medium, 15f, 20f, 0f, PmColor.TextPrimary)
    val ButtonPrimary = pmStyle(PmFont.Sans, FontWeight.SemiBold, 15f, 20f, 0.15f, PmColor.TextOnAccent)
    val Body = pmStyle(PmFont.Sans, FontWeight.Normal, 14f, 20f, 0f, PmColor.TextPrimary)
    val Label = pmStyle(PmFont.Sans, FontWeight.Medium, 14f, 20f, 0f, PmColor.TextPrimary)
    val LabelSmall = pmStyle(PmFont.Sans, FontWeight.Medium, 13f, 18f, 0f, PmColor.TextSecondary)
    val Caption = pmStyle(PmFont.Sans, FontWeight.Normal, 12f, 16f, 0f, PmColor.TextSecondary)
    val Overline = pmStyle(PmFont.Sans, FontWeight.Medium, 11f, 14f, 0.88f, PmColor.TextTertiary)

    val MonoDisplay = pmStyle(PmFont.Mono, FontWeight.Normal, 22f, 28f, 0f, PmColor.TextPrimary)
    val MonoState = pmStyle(PmFont.Mono, FontWeight.Normal, 15f, 20f, 0f, PmColor.TextSecondary)
    val MonoBody = pmStyle(PmFont.Mono, FontWeight.Normal, 13f, 18f, 0f, PmColor.TextPrimary)
    val MonoReport = pmStyle(PmFont.Mono, FontWeight.Normal, 12f, 18f, 0f, PmColor.TextPrimary)
    val MonoSmall = pmStyle(PmFont.Mono, FontWeight.Normal, 11f, 16f, 0f, PmColor.TextTertiary)
    val MonoUnit = pmStyle(PmFont.Mono, FontWeight.Normal, 13f, 18f, 0f, PmColor.TextSecondary)
}

object PmSpace {
    val s0 = 0.dp
    val s1 = 2.dp
    val s2 = 4.dp
    val s3 = 8.dp
    val s4 = 12.dp
    val s5 = 16.dp
    val s6 = 20.dp
    val s7 = 24.dp
    val s8 = 32.dp
    val s9 = 40.dp
    val s10 = 48.dp
    val s11 = 64.dp
}

object PmRadius {
    val Xs = 2.dp
    val Sm = 4.dp
    val Segment = 6.dp
    val Md = 8.dp
    val Lg = 12.dp
}

object PmSize {
    val TopBarHeight = 52.dp
    val DividerHeight = 1.dp
    val BannerMinHeight = 44.dp
    val ConnectKeyHeight = 64.dp
    val SegmentedHeight = 36.dp
    val TelemetryRowHeight = 36.dp
    val SheetHeaderHeight = 52.dp
    val ProfileRowHeight = 56.dp
    val ServerRowHeight = 48.dp
    val InputHeight = 40.dp
    val ButtonHeight = 40.dp
    val GhostHeight = 32.dp
    val TouchTargetMin = 48.dp
    val ContentMaxWidth = 440.dp
}

private val ProtomDarkScheme = darkColorScheme(
    background = PmColor.BgBase,
    onBackground = PmColor.TextPrimary,
    surface = PmColor.SurfaceS1,
    onSurface = PmColor.TextPrimary,
    primary = PmColor.AccentBase,
    onPrimary = PmColor.TextOnAccent,
    outline = PmColor.LineStrong,
    outlineVariant = PmColor.LineSubtle,
    error = PmColor.StatusDanger,
    onError = PmColor.TextPrimary,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProtomTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = ProtomDarkScheme) {
        CompositionLocalProvider(
            LocalRippleConfiguration provides null,
            LocalContentColor provides PmColor.TextPrimary,
            content = content,
        )
    }
}
