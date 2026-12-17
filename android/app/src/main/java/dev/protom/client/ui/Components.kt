package dev.protom.client.ui

import android.provider.Settings
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.state.BannerTone
import dev.protom.client.state.BannerUi
import dev.protom.client.state.SessionState

enum class DotKind {
    OK,
    WARNING,
    DANGER,
    UNKNOWN,
    DIM_CREAM,
}

@Composable
fun PmStatusDot(
    kind: DotKind,
    size: Dp = 8.dp,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(size)) {
        val radius = this.size.minDimension / 2f
        when (kind) {
            DotKind.OK -> drawCircle(color = PmColor.StatusOk, radius = radius)
            DotKind.DIM_CREAM -> drawCircle(color = PmColor.StatusOk.copy(alpha = 0.4f), radius = radius)
            DotKind.WARNING -> drawCircle(color = PmColor.StatusWarning, radius = radius)
            DotKind.DANGER -> drawCircle(color = PmColor.StatusDanger, radius = radius)
            DotKind.UNKNOWN -> {
                val strokePx = 1.dp.toPx()
                drawCircle(
                    color = PmColor.StatusUnknown,
                    radius = radius - strokePx / 2f,
                    style = Stroke(width = strokePx),
                )
            }
        }
    }
}

@Composable
fun PmHairlineDivider(
    modifier: Modifier = Modifier,
    color: Color = PmColor.LineSubtle,
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(PmSize.DividerHeight)
            .background(color)
    )
}

/**
 * 12dp chevron-down glyph (1.5dp stroke), one of the 5 allowed geometric glyphs.
 */
@Composable
fun ChevronDownGlyph(
    tint: Color = PmColor.TextSecondary,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(12.dp)) {
        val stroke = 1.5.dp.toPx()
        val path = androidx.compose.ui.graphics.Path().apply {
            moveTo(size.width * 0.22f, size.height * 0.38f)
            lineTo(size.width * 0.50f, size.height * 0.66f)
            lineTo(size.width * 0.78f, size.height * 0.38f)
        }
        drawPath(
            path = path,
            color = tint,
            style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round),
        )
    }
}

/**
 * 12dp horizontal overflow-dots glyph (···).
 */
@Composable
fun OverflowDotsGlyph(
    tint: Color = PmColor.TextSecondary,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(12.dp)) {
        val r = 1.1.dp.toPx()
        val cy = size.height / 2f
        drawCircle(tint, r, Offset(size.width * 0.18f, cy))
        drawCircle(tint, r, Offset(size.width * 0.50f, cy))
        drawCircle(tint, r, Offset(size.width * 0.82f, cy))
    }
}

/**
 * 16dp flat hairline checkbox with 1.5dp check glyph on cream when checked.
 */
@Composable
fun PmCheckbox(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val shape = RoundedCornerShape(PmRadius.Sm)
    Box(
        modifier = modifier
            .defaultMinSize(minWidth = PmSize.TouchTargetMin, minHeight = PmSize.TouchTargetMin)
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                role = Role.Checkbox,
                onClick = { onCheckedChange(!checked) },
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(16.dp)
                .clip(shape)
                .background(if (checked) PmColor.AccentBase else Color.Transparent)
                .then(
                    if (!checked) Modifier.border(1.dp, PmColor.LineStrong, shape) else Modifier
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (checked) {
                Canvas(modifier = Modifier.size(10.dp)) {
                    val stroke = 1.5.dp.toPx()
                    val path = androidx.compose.ui.graphics.Path().apply {
                        moveTo(size.width * 0.15f, size.height * 0.52f)
                        lineTo(size.width * 0.42f, size.height * 0.78f)
                        lineTo(size.width * 0.85f, size.height * 0.24f)
                    }
                    drawPath(
                        path = path,
                        color = PmColor.TextOnAccent,
                        style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round),
                    )
                }
            }
        }
    }
}

/**
 * 64dp tactile latching hero Connect key following docs/design-system.md §4.1.
 */
@Composable
fun PmConnectKey(
    state: SessionState,
    hasProfile: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val enabled = state != SessionState.STOPPING

    val isRaisedCream = !hasProfile || state == SessionState.IDLE || state == SessionState.FAILED
    val isEngaged = hasProfile && (state == SessionState.STARTING || state == SessionState.RUNNING || state == SessionState.STOPPING)

    val label = when {
        !hasProfile -> "Import profile"
        state == SessionState.STARTING -> "Cancel"
        state == SessionState.RUNNING -> "Disconnect"
        state == SessionState.STOPPING -> "Disconnecting…"
        else -> "Connect"
    }

    val stateDesc = when {
        !hasProfile -> "No profile imported"
        state == SessionState.STARTING -> "Connecting"
        state == SessionState.RUNNING -> "Connected"
        state == SessionState.STOPPING -> "Disconnecting"
        state == SessionState.FAILED -> "Failed"
        else -> "Idle"
    }

    val context = LocalContext.current
    val reducedMotion = remember(context) {
        runCatching {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
        }.getOrDefault(false)
    }

    val pressOffset by animateDpAsState(
        targetValue = if (pressed && isRaisedCream) 1.dp else 0.dp,
        animationSpec = tween(durationMillis = if (reducedMotion) 0 else 80),
        label = "connectKeyPressOffset",
    )

    val sweepProgress = if (state == SessionState.STARTING && !reducedMotion) {
        val transition = rememberInfiniteTransition(label = "connectSweep")
        val progress by transition.animateFloat(
            initialValue = -0.30f,
            targetValue = 1.0f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1200, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "sweepX",
        )
        progress
    } else {
        0f
    }

    val shape = RoundedCornerShape(PmRadius.Lg)
    val bodyColor = when {
        isRaisedCream && pressed -> PmColor.AccentPressed
        isRaisedCream -> PmColor.AccentBase
        isEngaged && pressed && enabled -> PmColor.SurfaceS4
        else -> PmColor.SurfaceS2
    }

    val textColor = when {
        isRaisedCream -> PmColor.TextOnAccent
        state == SessionState.STARTING -> PmColor.TextSecondary
        state == SessionState.RUNNING -> PmColor.TextPrimary
        else -> PmColor.TextTertiary
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(PmSize.ConnectKeyHeight)
            .clip(shape)
            .background(bodyColor)
            .then(
                if (isEngaged) Modifier.border(1.dp, PmColor.LineStrong, shape) else Modifier
            )
            .drawWithContent {
                val h = 1.dp.toPx()
                if (isRaisedCream && !pressed) {
                    // 1dp inner top highlight and 1dp inner bottom edge on raised cream key.
                    drawRect(
                        color = PmColor.AccentHighlight,
                        topLeft = Offset(0f, 0f),
                        size = Size(size.width, h),
                    )
                    drawRect(
                        color = PmColor.AccentEdge,
                        topLeft = Offset(0f, size.height - h),
                        size = Size(size.width, h),
                    )
                } else if (isEngaged) {
                    // 1dp inner sunken top edge on latched key.
                    drawRect(
                        color = PmColor.BgSunken,
                        topLeft = Offset(h, h),
                        size = Size(size.width - h * 2f, h),
                    )
                }
                if (state == SessionState.STARTING) {
                    val barH = 2.dp.toPx()
                    val segW = size.width * 0.30f
                    val startX = sweepProgress * size.width
                    drawRect(
                        color = PmColor.AccentBase,
                        topLeft = Offset(startX, size.height - barH - h),
                        size = Size(segW, barH),
                    )
                }
                drawContent()
            }
            .semantics {
                this.stateDescription = stateDesc
                this.contentDescription = "$label, $stateDesc"
            }
            .clickable(
                enabled = enabled,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
    ) {
        if (hasProfile && (state == SessionState.RUNNING || state == SessionState.STOPPING)) {
            val ledAlpha = if (state == SessionState.STOPPING) 0.4f else 1.0f
            Box(
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .padding(start = PmSpace.s6)
                    .size(6.dp)
                    .alpha(ledAlpha)
                    .clip(RoundedCornerShape(PmRadius.Xs))
                    .background(PmColor.AccentBase)
            )
        }

        Text(
            text = label,
            style = PmType.ButtonPrimary.copy(color = textColor),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier
                .align(Alignment.Center)
                .offset(y = pressOffset),
        )
    }
}

/**
 * Android static 36dp VPN mode cell preserving exact Desktop vertical rhythm (§4.2).
 */
@Composable
fun PmStaticVpnModeCell(
    locked: Boolean,
    modifier: Modifier = Modifier,
) {
    val trackShape = RoundedCornerShape(PmRadius.Md)
    val cellShape = RoundedCornerShape(PmRadius.Segment)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(PmSize.SegmentedHeight)
            .alpha(if (locked) 0.4f else 1.0f)
            .clip(trackShape)
            .background(PmColor.SurfaceS1)
            .border(1.dp, PmColor.LineDefault, trackShape)
            .padding(PmSpace.s1),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .fillMaxHeight()
                .clip(cellShape)
                .background(PmColor.SurfaceS3)
                .drawWithContent {
                    drawRect(
                        color = PmColor.LineHighlight,
                        topLeft = Offset.Zero,
                        size = Size(size.width, 1.dp.toPx()),
                    )
                    drawContent()
                }
                .padding(horizontal = PmSpace.s5),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "VPN",
                style = PmType.LabelSmall.copy(color = PmColor.TextPrimary),
                maxLines = 1,
            )
        }
        Spacer(modifier = Modifier.weight(1f))
        Text(
            text = "system-wide",
            style = PmType.Caption.copy(color = PmColor.TextTertiary),
            maxLines = 1,
            modifier = Modifier.padding(end = PmSpace.s4),
        )
    }
}

@Composable
fun PmSmallPrimaryButton(
    label: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val shape = RoundedCornerShape(PmRadius.Md)
    val bg = when {
        !enabled -> PmColor.SurfaceS2
        pressed -> PmColor.AccentPressed
        else -> PmColor.AccentBase
    }
    val fg = if (enabled) PmColor.TextOnAccent else PmColor.TextDisabled

    Box(
        modifier = modifier
            .defaultMinSize(minHeight = PmSize.TouchTargetMin)
            .clickable(
                enabled = enabled,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .height(PmSize.ButtonHeight)
                .clip(shape)
                .background(bg)
                .drawWithContent {
                    if (enabled && !pressed) {
                        val h = 1.dp.toPx()
                        drawRect(PmColor.AccentHighlight, Offset.Zero, Size(size.width, h))
                        drawRect(PmColor.AccentEdge, Offset(0f, size.height - h), Size(size.width, h))
                    }
                    drawContent()
                }
                .padding(horizontal = PmSpace.s5),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label,
                style = PmType.Label.copy(color = fg),
                maxLines = 1,
                modifier = Modifier.offset(y = if (enabled && pressed) 1.dp else 0.dp),
            )
        }
    }
}

@Composable
fun PmOutlineButton(
    label: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val shape = RoundedCornerShape(PmRadius.Md)
    val bg = if (enabled && pressed) PmColor.SurfaceS3 else Color.Transparent
    val borderColor = if (enabled) PmColor.LineStrong else PmColor.LineSubtle
    val fg = if (enabled) PmColor.TextPrimary else PmColor.TextDisabled

    Box(
        modifier = modifier
            .defaultMinSize(minHeight = PmSize.TouchTargetMin)
            .clickable(
                enabled = enabled,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .height(PmSize.ButtonHeight)
                .clip(shape)
                .background(bg)
                .border(1.dp, borderColor, shape)
                .padding(horizontal = PmSpace.s5),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label,
                style = PmType.Label.copy(color = fg),
                maxLines = 1,
            )
        }
    }
}

@Composable
fun PmGhostButton(
    label: String,
    enabled: Boolean = true,
    active: Boolean = false,
    tint: Color? = null,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val shape = RoundedCornerShape(PmRadius.Md)
    val bg = when {
        !enabled -> Color.Transparent
        pressed || active -> PmColor.SurfaceS3
        else -> Color.Transparent
    }
    val fg = when {
        !enabled -> PmColor.TextDisabled
        tint != null -> tint
        pressed || active -> PmColor.TextPrimary
        else -> PmColor.TextSecondary
    }

    Box(
        modifier = modifier
            .defaultMinSize(minHeight = PmSize.TouchTargetMin)
            .clickable(
                enabled = enabled,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .height(PmSize.GhostHeight)
                .clip(shape)
                .background(bg)
                .padding(horizontal = PmSpace.s4),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label,
                style = PmType.LabelSmall.copy(color = fg),
                maxLines = 1,
            )
        }
    }
}

@Composable
fun PmDestructiveButton(
    label: String,
    enabled: Boolean = true,
    height: Dp = PmSize.GhostHeight,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val shape = RoundedCornerShape(PmRadius.Md)
    val bg = if (enabled && pressed) PmColor.StatusDangerPressed else Color.Transparent
    val border = if (enabled) PmColor.StatusDangerLine else PmColor.LineSubtle
    val fg = if (enabled) PmColor.StatusDanger else PmColor.TextDisabled

    Box(
        modifier = modifier
            .defaultMinSize(minHeight = PmSize.TouchTargetMin)
            .clickable(
                enabled = enabled,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .height(height)
                .clip(shape)
                .background(bg)
                .border(1.dp, border, shape)
                .padding(horizontal = PmSpace.s4),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label,
                style = PmType.LabelSmall.copy(color = fg),
                maxLines = 1,
            )
        }
    }
}

@Composable
fun PmBanner(
    banner: BannerUi,
    onAction: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val barColor = if (banner.tone == BannerTone.WARNING) PmColor.StatusWarning else PmColor.StatusDanger
    Row(
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = PmSize.BannerMinHeight)
            .height(IntrinsicSize.Min)
            .background(PmColor.SurfaceS1),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .width(2.dp)
                .fillMaxHeight()
                .background(barColor)
        )
        Text(
            text = banner.message,
            style = PmType.Caption.copy(color = PmColor.TextPrimary),
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = PmSpace.s5, vertical = PmSpace.s3),
        )
        if (!banner.actionLabel.isNullOrEmpty()) {
            PmGhostButton(
                label = banner.actionLabel,
                tint = barColor,
                onClick = onAction,
                modifier = Modifier.padding(end = PmSpace.s2),
            )
        }
    }
    PmHairlineDivider()
}

@Composable
fun PmToast(
    message: String,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(PmRadius.Md)
    Box(
        modifier = modifier
            .clip(shape)
            .background(PmColor.SurfaceS1)
            .border(1.dp, PmColor.LineDefault, shape)
            .padding(horizontal = PmSpace.s5, vertical = PmSpace.s3),
    ) {
        Text(
            text = message,
            style = PmType.Caption.copy(color = PmColor.TextPrimary),
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun PmSheetDragHandle(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = PmSpace.s3, bottom = PmSpace.s2),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .width(32.dp)
                .height(3.dp)
                .clip(RoundedCornerShape(PmRadius.Xs))
                .background(PmColor.LineStrong)
        )
    }
}

@Composable
fun PmSheetHeader(
    title: String,
    count: Int? = null,
    gutter: Dp,
    onClose: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(PmSize.SheetHeaderHeight)
            .padding(start = gutter, end = (gutter - 8.dp).coerceAtLeast(8.dp)),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = PmType.Heading,
            maxLines = 1,
        )
        if (count != null) {
            Spacer(modifier = Modifier.width(PmSpace.s3))
            Text(
                text = count.toString(),
                style = PmType.MonoSmall,
                maxLines = 1,
            )
        }
        Spacer(modifier = Modifier.weight(1f))
        PmGhostButton(label = "Close", onClick = onClose)
    }
    PmHairlineDivider()
}

@Composable
fun PmProgressBar(
    progress: Float,
    modifier: Modifier = Modifier,
) {
    val clamped = progress.coerceIn(0f, 1f)
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(2.dp)
    ) {
        val r = CornerRadius(2.dp.toPx(), 2.dp.toPx())
        drawRoundRect(
            color = PmColor.LineDefault,
            cornerRadius = r,
            size = size,
        )
        if (clamped > 0f) {
            drawRoundRect(
                color = PmColor.AccentBase,
                cornerRadius = r,
                size = Size(size.width * clamped, size.height),
            )
        }
    }
}
