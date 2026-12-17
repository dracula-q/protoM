package dev.protom.client.ui

import android.os.Build
import android.view.HapticFeedbackConstants
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.state.ActiveSheet
import dev.protom.client.state.BannerAction
import dev.protom.client.state.ClientUiState
import dev.protom.client.state.Formatters
import dev.protom.client.state.ServerHealth
import dev.protom.client.state.SessionState

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun MainScreen(
    uiState: ClientUiState,
    onConnectKeyClick: () -> Unit,
    onOpenSheet: (ActiveSheet) -> Unit,
    onRetryStorage: () -> Unit,
    onHealthDotLongPress: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val view = LocalView.current

    // Tactile haptic confirmation on connected / rejection on failure only (§4.1).
    LaunchedEffect(uiState.snapshot.state) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            when (uiState.snapshot.state) {
                SessionState.RUNNING -> view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                SessionState.FAILED -> view.performHapticFeedback(HapticFeedbackConstants.REJECT)
                else -> Unit
            }
        }
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(PmColor.BgBase)
            .windowInsetsPadding(WindowInsets.safeDrawing),
        contentAlignment = Alignment.TopCenter,
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = PmSize.ContentMaxWidth),
        ) {
            val isNarrow = maxWidth < 380.dp
            val isCompactHeight = maxHeight < 600.dp
            val gutter: Dp = if (isNarrow) PmSpace.s6 else PmSpace.s7
            val viewportHeight = maxHeight

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = viewportHeight),
                    verticalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        TopBar(
                            uiState = uiState,
                            isNarrow = isNarrow,
                            gutter = gutter,
                            onOpenSheet = onOpenSheet,
                            onHealthDotLongPress = onHealthDotLongPress,
                        )
                        PmHairlineDivider()

                        if (uiState.banner != null) {
                            PmBanner(
                                banner = uiState.banner,
                                onAction = {
                                    if (uiState.banner.actionType == BannerAction.RETRY_STORAGE) {
                                        onRetryStorage()
                                    }
                                },
                            )
                        }

                        HeroSection(
                            uiState = uiState,
                            gutter = gutter,
                            compact = isCompactHeight,
                            onConnectKeyClick = onConnectKeyClick,
                            onOpenProfiles = { onOpenSheet(ActiveSheet.PROFILES) },
                        )
                    }

                    Column(modifier = Modifier.fillMaxWidth()) {
                        TelemetryStrip(
                            uiState = uiState,
                            gutter = gutter,
                            onOpenDiagnostics = { onOpenSheet(ActiveSheet.DIAGNOSTICS) },
                        )
                    }
                }
            }

            if (!uiState.toastMessage.isNullOrEmpty()) {
                PmToast(
                    message = uiState.toastMessage,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(horizontal = gutter, vertical = PmSpace.s5),
                )
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun TopBar(
    uiState: ClientUiState,
    isNarrow: Boolean,
    gutter: Dp,
    onOpenSheet: (ActiveSheet) -> Unit,
    onHealthDotLongPress: (String) -> Unit,
) {
    val healthKind = when {
        uiState.snapshot.state == SessionState.FAILED -> DotKind.DANGER
        uiState.snapshot.inMemoryOnly -> DotKind.WARNING
        else -> DotKind.OK
    }
    val healthSummary = when (healthKind) {
        DotKind.DANGER -> "Session error · ${uiState.snapshot.lastError.ifEmpty { "check diagnostics" }}"
        DotKind.WARNING -> "Secure storage unavailable · memory-only mode"
        else -> "Secure storage active"
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(PmSize.TopBarHeight)
            .padding(start = gutter, end = (gutter - 8.dp).coerceAtLeast(8.dp)),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val wordmark = remember {
            buildAnnotatedString {
                withStyle(SpanStyle(color = PmColor.TextPrimary)) { append("proto") }
                withStyle(SpanStyle(color = PmColor.AccentBase)) { append("M") }
            }
        }
        Text(text = wordmark, style = PmType.Wordmark, maxLines = 1)
        Spacer(modifier = Modifier.width(PmSpace.s3))
        Box(
            modifier = Modifier
                .combinedClickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = { onHealthDotLongPress(healthSummary) },
                    onLongClick = { onHealthDotLongPress(healthSummary) },
                )
                .padding(PmSpace.s2),
            contentAlignment = Alignment.Center,
        ) {
            PmStatusDot(kind = healthKind, size = 8.dp)
        }
        Spacer(modifier = Modifier.weight(1f))
        PmGhostButton(
            label = "Profiles",
            active = uiState.activeSheet == ActiveSheet.PROFILES,
            onClick = { onOpenSheet(ActiveSheet.PROFILES) },
        )
        PmGhostButton(
            label = if (isNarrow) "Diag" else "Diagnostics",
            active = uiState.activeSheet == ActiveSheet.DIAGNOSTICS,
            onClick = { onOpenSheet(ActiveSheet.DIAGNOSTICS) },
        )
    }
}

@Composable
private fun HeroSection(
    uiState: ClientUiState,
    gutter: Dp,
    compact: Boolean,
    onConnectKeyClick: () -> Unit,
    onOpenProfiles: () -> Unit,
) {
    val topPad = if (compact) PmSpace.s6 else PmSpace.s8
    val gapAfterTitle = if (compact) PmSpace.s5 else PmSpace.s6
    val gapAfterMode = if (compact) PmSpace.s5 else PmSpace.s7
    val gapAfterKey = if (compact) PmSpace.s5 else PmSpace.s7
    val gapAfterState = if (compact) PmSpace.s5 else PmSpace.s5

    val profile = uiState.activeProfile
    val snap = uiState.snapshot
    val isLive = snap.state == SessionState.RUNNING

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = gutter)
            .padding(top = topPad, bottom = topPad),
    ) {
        Text(text = "PROFILE", style = PmType.Overline, maxLines = 1)
        Spacer(modifier = Modifier.height(PmSpace.s2))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    role = Role.Button,
                    onClick = onOpenProfiles,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = profile?.name ?: "No profile",
                    style = PmType.Title.copy(
                        color = if (profile != null) PmColor.TextPrimary else PmColor.TextTertiary,
                    ),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(modifier = Modifier.width(6.dp))
                ChevronDownGlyph(tint = PmColor.TextSecondary)
            }
            Spacer(modifier = Modifier.width(PmSpace.s3))
            if (uiState.activeProfileNeedsReconnect) {
                Text(
                    text = "Reconnect to apply",
                    style = PmType.Caption.copy(color = PmColor.AccentBase),
                    maxLines = 1,
                )
            } else if (profile != null) {
                val n = profile.serverCount
                Text(
                    text = if (n == 1) "1 server" else "$n servers",
                    style = PmType.MonoSmall,
                    maxLines = 1,
                )
            }
        }

        Spacer(modifier = Modifier.height(gapAfterTitle))

        PmStaticVpnModeCell(locked = uiState.isSessionActive)

        Spacer(modifier = Modifier.height(gapAfterMode))

        PmConnectKey(
            state = snap.state,
            hasProfile = profile != null,
            onClick = onConnectKeyClick,
        )

        Spacer(modifier = Modifier.height(gapAfterKey))

        StateLine(uiState = uiState)

        Spacer(modifier = Modifier.height(gapAfterState))

        CounterRow(
            payloadTx = snap.counters.payloadTxBytes,
            payloadRx = snap.counters.payloadRxBytes,
            wireTx = snap.counters.totalWireTxBytes,
            wireRx = snap.counters.totalWireRxBytes,
            isLive = isLive,
        )
    }
}

@Composable
private fun StateLine(uiState: ClientUiState) {
    val snap = uiState.snapshot
    val dotKind = when (snap.state) {
        SessionState.IDLE -> DotKind.UNKNOWN
        SessionState.STARTING, SessionState.STOPPING -> DotKind.DIM_CREAM
        SessionState.RUNNING -> DotKind.OK
        SessionState.FAILED -> DotKind.DANGER
    }
    val stateWord = when (snap.state) {
        SessionState.IDLE -> "Idle"
        SessionState.STARTING -> "Connecting…"
        SessionState.RUNNING -> "Connected"
        SessionState.STOPPING -> "Disconnecting…"
        SessionState.FAILED -> {
            val reason = snap.lastError.ifEmpty { "connection failed" }
            "Failed · $reason"
        }
    }
    val wordColor = if (snap.state == SessionState.FAILED) PmColor.StatusDanger else PmColor.TextPrimary

    val rightText = when (snap.state) {
        SessionState.IDLE -> "VPN · MTU ${snap.mtu}"
        SessionState.STARTING -> "opening tunnel"
        SessionState.RUNNING -> Formatters.formatUptime(snap.uptimeSec)
        SessionState.STOPPING -> "—"
        SessionState.FAILED -> snap.lastErrorCode.ifEmpty { "ERROR" }
    }
    val rightStyle = when (snap.state) {
        SessionState.RUNNING -> PmType.MonoState
        SessionState.FAILED -> PmType.MonoSmall
        else -> PmType.Caption
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        PmStatusDot(kind = dotKind, size = 8.dp)
        Spacer(modifier = Modifier.width(PmSpace.s3))
        Text(
            text = stateWord,
            style = PmType.State.copy(color = wordColor),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Spacer(modifier = Modifier.width(PmSpace.s3))
        Text(
            text = rightText,
            style = rightStyle,
            maxLines = 1,
        )
    }
}

@Composable
private fun CounterRow(
    payloadTx: Long,
    payloadRx: Long,
    wireTx: Long,
    wireRx: Long,
    isLive: Boolean,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(PmSpace.s7),
    ) {
        CounterColumn(
            label = "TX",
            payloadBytes = payloadTx,
            wireBytes = wireTx,
            isLive = isLive,
            modifier = Modifier.weight(1f),
        )
        CounterColumn(
            label = "RX",
            payloadBytes = payloadRx,
            wireBytes = wireRx,
            isLive = isLive,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun CounterColumn(
    label: String,
    payloadBytes: Long,
    wireBytes: Long,
    isLive: Boolean,
    modifier: Modifier = Modifier,
) {
    val formatted = Formatters.formatBytes(payloadBytes)
    val valueColor = if (isLive) PmColor.TextPrimary else PmColor.TextTertiary
    val unitColor = if (isLive) PmColor.TextSecondary else PmColor.TextTertiary

    Column(modifier = modifier) {
        Text(text = label, style = PmType.Overline, maxLines = 1)
        Spacer(modifier = Modifier.height(PmSpace.s2))
        Row(verticalAlignment = Alignment.Bottom) {
            Text(
                text = formatted.number,
                style = PmType.MonoDisplay.copy(color = valueColor),
                maxLines = 1,
            )
            Spacer(modifier = Modifier.width(4.dp))
            Text(
                text = formatted.unit,
                style = PmType.MonoUnit.copy(color = unitColor),
                maxLines = 1,
                modifier = Modifier.padding(bottom = 2.dp),
            )
        }
        Spacer(modifier = Modifier.height(PmSpace.s2))
        Text(
            text = "wire ${Formatters.formatBytesInline(wireBytes)}",
            style = PmType.MonoSmall,
            maxLines = 1,
        )
    }
}

@Composable
private fun TelemetryStrip(
    uiState: ClientUiState,
    gutter: Dp,
    onOpenDiagnostics: () -> Unit,
) {
    val snap = uiState.snapshot
    val profile = uiState.activeProfile
    val isLive = snap.state == SessionState.RUNNING
    val liveColor = if (isLive) PmColor.TextPrimary else PmColor.TextTertiary

    val vpnValue = if (isLive) "active · MTU ${snap.mtu}" else "ready · MTU ${snap.mtu}"
    val ipv6Word = if (snap.ipv6Policy == "tunnel") "IPv6 tunnelled" else "IPv6 blocked"
    val dnsValue = "via tunnel · $ipv6Word"

    val firstServer = snap.servers.firstOrNull()
    val serverName = firstServer?.name?.ifEmpty { null }
        ?: profile?.serverNames?.firstOrNull()?.ifEmpty { null }
        ?: "—"
    val probeEntry = uiState.diagnosticsState.probeResults[0]
    val latencyMs = when {
        firstServer != null && firstServer.latencyMs > 0L -> firstServer.latencyMs
        probeEntry != null && probeEntry.reachable -> probeEntry.latencyMs
        else -> null
    }
    val serverDot = when {
        firstServer?.cooling == true -> DotKind.WARNING
        snap.serverState == ServerHealth.OK -> DotKind.OK
        snap.serverState == ServerHealth.DEGRADED -> DotKind.WARNING
        snap.serverState == ServerHealth.FAILED -> DotKind.DANGER
        probeEntry?.reachable == true -> DotKind.OK
        else -> DotKind.UNKNOWN
    }
    val serverStatusWord = when {
        firstServer?.cooling == true -> "cooling"
        snap.serverState == ServerHealth.OK -> "ok"
        snap.serverState == ServerHealth.DEGRADED -> "degraded"
        snap.serverState == ServerHealth.FAILED -> "failed"
        probeEntry?.reachable == true -> "ok"
        else -> "unknown"
    }

    val poolText = if (snap.counters.cutoffLimit > 0) {
        "${snap.counters.activeStreams} active · pool ${snap.counters.poolConns}/${snap.counters.cutoffLimit}"
    } else {
        "${snap.counters.activeStreams} active · pool ${snap.counters.poolConns}"
    }

    PmHairlineDivider()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = gutter, vertical = PmSpace.s3),
    ) {
        TelemetryRow(label = "VPN", value = vpnValue, valueColor = liveColor)
        TelemetryRow(label = "DNS", value = dnsValue, valueColor = liveColor)

        // SERVER row taps open Diagnostics (§5.1).
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(PmSize.TelemetryRowHeight)
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    role = Role.Button,
                    onClick = onOpenDiagnostics,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "SERVER", style = PmType.Overline, maxLines = 1)
            Spacer(modifier = Modifier.width(PmSpace.s4))
            Row(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "$serverName · ${Formatters.formatLatency(latencyMs)}",
                    style = PmType.MonoBody.copy(color = liveColor),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(modifier = Modifier.width(PmSpace.s3))
                PmStatusDot(kind = serverDot, size = 6.dp)
                Spacer(modifier = Modifier.width(PmSpace.s2))
                Text(
                    text = serverStatusWord,
                    style = PmType.MonoSmall.copy(
                        color = when (serverDot) {
                            DotKind.OK -> PmColor.StatusOk
                            DotKind.WARNING -> PmColor.StatusWarning
                            DotKind.DANGER -> PmColor.StatusDanger
                            else -> PmColor.TextTertiary
                        }
                    ),
                    maxLines = 1,
                )
            }
        }

        // STREAMS row.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(PmSize.TelemetryRowHeight),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "STREAMS", style = PmType.Overline, maxLines = 1)
            Spacer(modifier = Modifier.width(PmSpace.s4))
            Row(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = poolText,
                    style = PmType.MonoBody.copy(color = liveColor),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (snap.counters.failures > 0) {
                    Text(
                        text = " · ${snap.counters.failures} fail",
                        style = PmType.MonoBody.copy(color = PmColor.StatusWarning),
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@Composable
private fun TelemetryRow(
    label: String,
    value: String,
    valueColor: androidx.compose.ui.graphics.Color,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(PmSize.TelemetryRowHeight),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text = label, style = PmType.Overline, maxLines = 1)
        Spacer(modifier = Modifier.width(PmSpace.s4))
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) {
            Text(
                text = value,
                style = PmType.MonoBody.copy(color = valueColor),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
