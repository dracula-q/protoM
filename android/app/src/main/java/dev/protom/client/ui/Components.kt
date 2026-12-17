package dev.protom.client.ui

import android.provider.Settings
import androidx.compose.animation.animateColorAsState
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
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.R
import dev.protom.client.state.BannerTone
import dev.protom.client.state.BannerUi
import dev.protom.client.state.SessionState
import dev.protom.client.state.TrafficSampleUi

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
        !hasProfile -> stringResource(R.string.connect_import_profile)
        state == SessionState.STARTING -> stringResource(R.string.connect_cancel)
        state == SessionState.RUNNING -> stringResource(R.string.connect_disconnect)
        state == SessionState.STOPPING -> stringResource(R.string.connect_disconnecting)
        else -> stringResource(R.string.connect_connect)
    }

    val stateDesc = when {
        !hasProfile -> stringResource(R.string.state_no_profile)
        state == SessionState.STARTING -> stringResource(R.string.state_connecting)
        state == SessionState.RUNNING -> stringResource(R.string.state_connected)
        state == SessionState.STOPPING -> stringResource(R.string.state_disconnecting)
        state == SessionState.FAILED -> stringResource(R.string.state_failed)
        else -> stringResource(R.string.state_idle)
    }
    val a11yLabel = stringResource(R.string.a11y_connect_key, label, stateDesc)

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
                this.contentDescription = a11yLabel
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
                text = stringResource(R.string.mode_vpn),
                style = PmType.LabelSmall.copy(color = PmColor.TextPrimary),
                maxLines = 1,
            )
        }
        Spacer(modifier = Modifier.weight(1f))
        Text(
            text = stringResource(R.string.mode_system_wide),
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
    PmBannerRow(
        message = banner.message,
        tone = banner.tone,
        actionLabel = banner.actionLabel,
        onAction = onAction,
        modifier = modifier,
    )
}

/**
 * Full-width banner (§4.4): surface.s1, 2dp ochre/brick left bar, body text,
 * optional ghost action on the right, 1dp line.subtle bottom. Never a floating card.
 */
@Composable
fun PmBannerRow(
    message: String,
    tone: BannerTone,
    actionLabel: String?,
    onAction: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val barColor = if (tone == BannerTone.WARNING) PmColor.StatusWarning else PmColor.StatusDanger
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
            text = message,
            style = PmType.Caption.copy(color = PmColor.TextPrimary),
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = PmSpace.s5, vertical = PmSpace.s3),
        )
        if (!actionLabel.isNullOrEmpty()) {
            PmGhostButton(
                label = actionLabel,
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
        PmGhostButton(label = stringResource(R.string.action_close), onClick = onClose)
    }
    PmHairlineDivider()
}

@Composable
fun PmProgressBar(
    progress: Float,
    modifier: Modifier = Modifier,
    fillColor: Color = PmColor.AccentBase,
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
                color = fillColor,
                cornerRadius = r,
                size = Size(size.width * clamped, size.height),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Settings primitives: flat toggle, toggle row, action row, segmented track,
// text input, list editor, badges. Same key-cap language as the rest of the
// system: 1dp hairlines, surface steps, cream only for the "on" indicator.
// ---------------------------------------------------------------------------

/** True when the system animator scale is 0 (reduced motion, §4). */
@Composable
fun rememberReducedMotion(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        runCatching {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
        }.getOrDefault(false)
    }
}

/** Section overline inside sheets: 24dp above, 8dp below (§5.4). */
@Composable
fun PmOverline(
    text: String,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = PmSpace.s7, bottom = PmSpace.s3),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = text,
            style = PmType.Overline,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
        )
        if (trailing != null) {
            Spacer(modifier = Modifier.weight(1f))
            trailing()
        }
    }
}

/**
 * Visual-only flat switch: 36x20 track, radius 4, 1dp hairline. Off: hollow
 * track with a tertiary 12dp cap on the left. On: s3 track with a 1dp
 * highlight edge and a cream cap (the "LED") on the right. Never interactive
 * by itself; the owning row handles the toggle so the hit target is the row.
 */
@Composable
fun PmToggleVisual(
    checked: Boolean,
    pressed: Boolean = false,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val reducedMotion = rememberReducedMotion()
    val knobOffset by animateDpAsState(
        targetValue = if (checked) 20.dp else 4.dp,
        animationSpec = tween(durationMillis = if (reducedMotion) 0 else 120),
        label = "toggleKnob",
    )
    val shape = RoundedCornerShape(PmRadius.Sm)
    val trackFill = when {
        checked && pressed -> PmColor.SurfaceS4
        checked -> PmColor.SurfaceS3
        pressed -> PmColor.SurfaceS2
        else -> Color.Transparent
    }
    val border = if (checked) PmColor.LineHover else PmColor.LineStrong
    val knob = if (checked) PmColor.AccentBase else PmColor.TextTertiary
    Box(
        modifier = modifier
            .alpha(if (enabled) 1f else 0.4f)
            .size(width = 36.dp, height = 20.dp)
            .clip(shape)
            .background(trackFill)
            .border(1.dp, border, shape)
            .drawWithContent {
                if (checked) {
                    drawRect(
                        color = PmColor.LineHighlight,
                        topLeft = Offset(1.dp.toPx(), 1.dp.toPx()),
                        size = Size(size.width - 2.dp.toPx(), 1.dp.toPx()),
                    )
                }
                drawContent()
            },
    ) {
        Box(
            modifier = Modifier
                .align(Alignment.CenterStart)
                .offset(x = knobOffset)
                .size(12.dp)
                .clip(RoundedCornerShape(PmRadius.Xs))
                .background(knob)
        )
    }
}

/** Standalone toggle with a 48dp hit target, for compact inline use. */
@Composable
fun PmToggle(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    Box(
        modifier = modifier
            .defaultMinSize(minWidth = PmSize.TouchTargetMin, minHeight = PmSize.TouchTargetMin)
            .toggleable(
                value = checked,
                interactionSource = interactionSource,
                indication = null,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            ),
        contentAlignment = Alignment.Center,
    ) {
        PmToggleVisual(checked = checked, pressed = pressed, enabled = enabled)
    }
}

/** Settings row: title + optional caption on the left, flat toggle on the right. Whole row toggles. */
@Composable
fun PmToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    caption: String? = null,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = PmSize.ProfileRowHeight)
            .toggleable(
                value = checked,
                interactionSource = interactionSource,
                indication = null,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(vertical = PmSpace.s3),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = PmType.Body.copy(color = if (enabled) PmColor.TextPrimary else PmColor.TextDisabled),
            )
            if (!caption.isNullOrEmpty()) {
                Spacer(modifier = Modifier.height(PmSpace.s1))
                Text(text = caption, style = PmType.Caption)
            }
        }
        Spacer(modifier = Modifier.width(PmSpace.s5))
        PmToggleVisual(checked = checked, pressed = pressed, enabled = enabled)
    }
}

/** Settings row with a trailing ghost action (e.g. "Open system VPN settings"). */
@Composable
fun PmActionRow(
    title: String,
    actionLabel: String,
    onClick: () -> Unit,
    caption: String? = null,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = PmSize.ProfileRowHeight)
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick,
            )
            .padding(vertical = PmSpace.s3),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = PmType.Body)
            if (!caption.isNullOrEmpty()) {
                Spacer(modifier = Modifier.height(PmSpace.s1))
                Text(text = caption, style = PmType.Caption)
            }
        }
        Spacer(modifier = Modifier.width(PmSpace.s3))
        PmGhostButton(label = actionLabel, enabled = enabled, onClick = onClick)
    }
}

/**
 * 36dp segmented track (§4.2): s1 fill, 1dp line.default, 2dp padding, 32dp
 * segments with radius 6. Selected = s3 key cap with a 1dp highlight top line.
 * [weights] lets long localized labels (e.g. RU) take proportionally more room;
 * null keeps equal widths.
 */
@Composable
fun PmSegmentedTrack(
    options: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    weights: List<Float>? = null,
) {
    val trackShape = RoundedCornerShape(PmRadius.Md)
    val cellShape = RoundedCornerShape(PmRadius.Segment)
    val reducedMotion = rememberReducedMotion()
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(PmSize.SegmentedHeight)
            .alpha(if (enabled) 1f else 0.4f)
            .clip(trackShape)
            .background(PmColor.SurfaceS1)
            .border(1.dp, PmColor.LineDefault, trackShape)
            .padding(PmSpace.s1)
            .selectableGroup(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        options.forEachIndexed { index, label ->
            val selected = index == selectedIndex
            val interactionSource = remember { MutableInteractionSource() }
            val pressed by interactionSource.collectIsPressedAsState()
            val fill by animateColorAsState(
                targetValue = when {
                    selected && pressed -> PmColor.SurfaceS4
                    selected -> PmColor.SurfaceS3
                    pressed -> PmColor.SurfaceS2
                    else -> PmColor.SurfaceS1
                },
                animationSpec = tween(durationMillis = if (reducedMotion) 0 else 180),
                label = "segmentFill",
            )
            val textColor by animateColorAsState(
                targetValue = if (selected) PmColor.TextPrimary else PmColor.TextTertiary,
                animationSpec = tween(durationMillis = if (reducedMotion) 0 else 180),
                label = "segmentText",
            )
            val w = weights?.getOrNull(index) ?: 1f
            Box(
                modifier = Modifier
                    .weight(w)
                    .fillMaxHeight()
                    .clip(cellShape)
                    .background(fill)
                    .drawWithContent {
                        if (selected) {
                            drawRect(
                                color = PmColor.LineHighlight,
                                topLeft = Offset.Zero,
                                size = Size(size.width, 1.dp.toPx()),
                            )
                        }
                        drawContent()
                    }
                    .selectable(
                        selected = selected,
                        interactionSource = interactionSource,
                        indication = null,
                        enabled = enabled,
                        role = Role.Tab,
                        onClick = { if (!selected) onSelect(index) },
                    )
                    .padding(horizontal = PmSpace.s2),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    style = PmType.LabelSmall.copy(color = textColor),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

/**
 * 40dp flat text input (§4.4): bg.base well, 1dp line.default, cream border on
 * focus, brick border on error. Placeholder in body tertiary. Pass
 * [secret] = true for anything that may carry a token (subscription URLs): the
 * value is masked and autocorrect / suggestions are off, so it is never echoed.
 */
@Composable
fun PmTextInput(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    isError: Boolean = false,
    enabled: Boolean = true,
    secret: Boolean = false,
    mono: Boolean = false,
    keyboardType: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Done,
    onImeAction: () -> Unit = {},
) {
    val interactionSource = remember { MutableInteractionSource() }
    val focused by interactionSource.collectIsFocusedAsState()
    val shape = RoundedCornerShape(PmRadius.Md)
    val borderColor = when {
        isError -> PmColor.StatusDanger
        focused -> PmColor.AccentBase
        else -> PmColor.LineDefault
    }
    val textStyle = if (mono) PmType.MonoBody else PmType.Body
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        enabled = enabled,
        singleLine = true,
        textStyle = textStyle.copy(color = if (enabled) PmColor.TextPrimary else PmColor.TextDisabled),
        cursorBrush = SolidColor(PmColor.AccentBase),
        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (secret) KeyboardType.Password else keyboardType,
            autoCorrectEnabled = false,
            imeAction = imeAction,
        ),
        keyboardActions = KeyboardActions(onAny = { onImeAction() }),
        interactionSource = interactionSource,
        modifier = modifier
            .fillMaxWidth()
            .height(PmSize.InputHeight),
        decorationBox = { inner ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(shape)
                    .background(PmColor.BgBase)
                    .border(1.dp, borderColor, shape)
                    .padding(horizontal = PmSpace.s4),
                contentAlignment = Alignment.CenterStart,
            ) {
                if (value.isEmpty()) {
                    Text(
                        text = placeholder,
                        style = PmType.Body.copy(color = PmColor.TextTertiary),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                inner()
            }
        },
    )
}

/**
 * Inline list editor: input + Add ghost, then one 40dp mono row per entry with
 * a Remove ghost. [normalize] returns the canonical entry or null when invalid.
 */
@Composable
fun PmListEditor(
    items: List<String>,
    placeholder: String,
    emptyText: String,
    invalidText: String,
    duplicateText: String,
    normalize: (String) -> String?,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Uri,
) {
    var draft by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val submit: () -> Unit = {
        val raw = draft.trim()
        if (raw.isNotEmpty()) {
            val normalized = normalize(raw)
            when {
                normalized == null -> error = invalidText
                items.any { it.equals(normalized, ignoreCase = true) } -> error = duplicateText
                else -> {
                    onAdd(normalized)
                    draft = ""
                    error = null
                }
            }
        }
    }
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmTextInput(
                value = draft,
                onValueChange = {
                    draft = it
                    error = null
                },
                placeholder = placeholder,
                isError = error != null,
                enabled = enabled,
                mono = true,
                keyboardType = keyboardType,
                onImeAction = submit,
                modifier = Modifier.weight(1f),
            )
            Spacer(modifier = Modifier.width(PmSpace.s2))
            PmGhostButton(
                label = stringResource(R.string.action_add),
                enabled = enabled && draft.isNotBlank(),
                onClick = submit,
            )
        }
        if (error != null) {
            Spacer(modifier = Modifier.height(PmSpace.s2))
            Text(text = error.orEmpty(), style = PmType.Caption.copy(color = PmColor.StatusDanger))
        }
        Spacer(modifier = Modifier.height(PmSpace.s2))
        if (items.isEmpty()) {
            Text(
                text = emptyText,
                style = PmType.Caption.copy(color = PmColor.TextTertiary),
                modifier = Modifier.padding(vertical = PmSpace.s3),
            )
        } else {
            items.forEachIndexed { idx, item ->
                val removeDesc = stringResource(R.string.a11y_remove_item, item)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = PmSize.InputHeight),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = item,
                        style = PmType.MonoBody,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    PmGhostButton(
                        label = stringResource(R.string.action_remove),
                        enabled = enabled,
                        onClick = { onRemove(item) },
                        modifier = Modifier.semantics { contentDescription = removeDesc },
                    )
                }
                if (idx < items.lastIndex) PmHairlineDivider()
            }
        }
    }
}

/** Mono badge with a 1dp hairline (version, counts). */
@Composable
fun PmMonoBadge(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = PmColor.TextPrimary,
) {
    val shape = RoundedCornerShape(PmRadius.Sm)
    Box(
        modifier = modifier
            .clip(shape)
            .border(1.dp, PmColor.LineStrong, shape)
            .padding(horizontal = PmSpace.s3, vertical = PmSpace.s1),
        contentAlignment = Alignment.Center,
    ) {
        Text(text = text, style = PmType.MonoSmall.copy(color = color), maxLines = 1)
    }
}

/** Dot + short status word, e.g. brick "Error" badge on a subscription row. */
@Composable
fun PmStatusWord(
    kind: DotKind,
    text: String,
    modifier: Modifier = Modifier,
) {
    val color = when (kind) {
        DotKind.OK -> PmColor.StatusOk
        DotKind.WARNING -> PmColor.StatusWarning
        DotKind.DANGER -> PmColor.StatusDanger
        else -> PmColor.TextTertiary
    }
    Row(modifier = modifier, verticalAlignment = Alignment.CenterVertically) {
        PmStatusDot(kind = kind, size = 6.dp)
        Spacer(modifier = Modifier.width(PmSpace.s2))
        Text(text = text, style = PmType.Caption.copy(color = color), maxLines = 1)
    }
}

/**
 * Small, quiet "Update x.y.z" chip for the hero overline row: radius 4,
 * 1dp line.strong, a 6dp cream dot and a labelSmall word. Not a pill.
 */
@Composable
fun PmUpdateChip(
    version: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val shape = RoundedCornerShape(PmRadius.Sm)
    val a11y = stringResource(R.string.a11y_update_chip, version)
    Row(
        modifier = modifier
            .clip(shape)
            .background(if (pressed) PmColor.SurfaceS3 else Color.Transparent)
            .border(1.dp, PmColor.LineStrong, shape)
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            )
            .semantics { contentDescription = a11y }
            .padding(horizontal = PmSpace.s3, vertical = PmSpace.s1),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        PmStatusDot(kind = DotKind.OK, size = 6.dp)
        Spacer(modifier = Modifier.width(PmSpace.s2))
        Text(
            text = stringResource(R.string.update_chip, version),
            style = PmType.LabelSmall.copy(color = PmColor.TextSecondary),
            maxLines = 1,
        )
    }
}

// ---------------------------------------------------------------------------
// Live throughput sparkline (same geometry and palette as the desktop client)
// ---------------------------------------------------------------------------

/** Pure sparkline math (no Compose types) so it stays trivially testable. */
internal object PmSparklineMath {
    /** Keeps near-idle traffic flat instead of auto-scaling keepalives into spikes. */
    const val SCALE_FLOOR_BPS = 8_000.0

    /** Fixed horizontal capacity: 60 one-second samples. */
    const val SLOTS = 60

    /** Shared vertical scale: peak of both series + 15% headroom, never below the floor. */
    fun scale(rx: List<Double>, tx: List<Double>): Double {
        var peak = 0.0
        for (v in rx) if (v > peak) peak = v
        for (v in tx) if (v > peak) peak = v
        return maxOf(SCALE_FLOOR_BPS, peak * 1.15)
    }

    /**
     * Maps a series to (x, y) pairs: right-aligned across [slots] so the newest
     * sample sits on the right edge, 0 B/s on [bottomY], [scale] on [topY].
     */
    fun points(series: List<Double>, slots: Int, width: Float, topY: Float, bottomY: Float, scale: Double): List<Offset> {
        val n = series.size
        if (n == 0) return emptyList()
        val s = maxOf(slots, n)
        val span = bottomY - topY
        return series.mapIndexed { i, raw ->
            val x = if (s <= 1) width else (s - n + i).toFloat() / (s - 1).toFloat() * width
            val v = if (raw.isNaN() || raw < 0.0) 0.0 else raw
            val frac = (v / scale).toFloat().coerceAtMost(1f)
            Offset(x, bottomY - frac * span)
        }
    }
}

/**
 * Quiet monochrome TX/RX sparkline (48dp): 1dp line.subtle top frame, 1dp
 * line.default baseline, TX polyline in muted bone, RX polyline in cream over
 * a barely-there cream wash. Retained (stopped) history draws in tertiary
 * bone. Nothing animates: the line simply redraws on each 1 s sample, so it
 * is calm and reduced-motion safe by construction. Empty → baseline only.
 */
@Composable
fun PmThroughputSparkline(
    samples: List<TrafficSampleUi>,
    live: Boolean,
    a11yLabel: String,
    modifier: Modifier = Modifier,
) {
    val rx = remember(samples) { samples.map { it.rxBps } }
    val tx = remember(samples) { samples.map { it.txBps } }
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(48.dp)
            .semantics { contentDescription = a11yLabel },
    ) {
        val hair = 1.dp.toPx()
        drawRect(color = PmColor.LineSubtle, topLeft = Offset.Zero, size = Size(size.width, hair))
        drawRect(color = PmColor.LineDefault, topLeft = Offset(0f, size.height - hair), size = Size(size.width, hair))
        if (rx.isEmpty() && tx.isEmpty()) return@Canvas

        val rxW = 1.5.dp.toPx()
        val txW = 1.dp.toPx()
        val scale = PmSparklineMath.scale(rx, tx)
        val topY = hair + 4.dp.toPx()
        val baseY = size.height - hair
        val bottomY = baseY - rxW / 2f
        val w = size.width - rxW / 2f
        val rxPts = PmSparklineMath.points(rx, PmSparklineMath.SLOTS, w, topY, bottomY, scale)
        val txPts = PmSparklineMath.points(tx, PmSparklineMath.SLOTS, w, topY, bottomY, scale)

        val rxStroke = if (live) PmColor.AccentBase else PmColor.TextTertiary
        val rxWash = if (live) PmColor.AccentBase.copy(alpha = 0.07f) else PmColor.TextTertiary.copy(alpha = 0.06f)
        val txStroke = if (live) PmColor.TextSecondary.copy(alpha = 0.85f) else PmColor.TextDisabled

        if (rxPts.size > 1) {
            val wash = Path().apply {
                moveTo(rxPts.first().x, baseY)
                rxPts.forEach { lineTo(it.x, it.y) }
                lineTo(rxPts.last().x, baseY)
                close()
            }
            drawPath(wash, color = rxWash)
        }
        fun polyline(pts: List<Offset>, color: Color, width: Float) {
            if (pts.size < 2) return
            val p = Path().apply {
                moveTo(pts.first().x, pts.first().y)
                for (i in 1 until pts.size) lineTo(pts[i].x, pts[i].y)
            }
            drawPath(p, color = color, style = Stroke(width = width, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
        polyline(txPts, txStroke, txW)
        polyline(rxPts, rxStroke, rxW)
    }
}
