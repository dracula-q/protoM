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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.R
import dev.protom.client.state.ActiveSheet
import dev.protom.client.state.BannerAction
import dev.protom.client.state.BannerTone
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
    onDisengageKillSwitch: () -> Unit = {},
    onOpenUpdates: () -> Unit = {},
) {
    val view = LocalView.current
    val killSwitchActive = uiState.killSwitchActive || uiState.snapshot.killSwitchActive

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
                            killSwitchActive = killSwitchActive,
                            onOpenSheet = onOpenSheet,
                            onHealthDotLongPress = onHealthDotLongPress,
                        )
                        PmHairlineDivider()

                        // Contextual banners only when relevant (§5.1): Kill Switch first.
                        if (killSwitchActive) {
                            PmBannerRow(
                                message = stringResource(R.string.banner_kill_switch_active),
                                tone = BannerTone.DANGER,
                                actionLabel = stringResource(R.string.action_disengage),
                                onAction = onDisengageKillSwitch,
                            )
                        }

                        val banner = uiState.banner
                        if (banner != null &&
                            banner.actionType != BannerAction.DISENGAGE_KILL_SWITCH &&
                            banner.actionType != BannerAction.OPEN_UPDATES
                        ) {
                            val isStorage = banner.actionType == BannerAction.RETRY_STORAGE
                            PmBannerRow(
                                message = if (isStorage) {
                                    stringResource(R.string.banner_storage_unavailable)
                                } else {
                                    banner.message
                                },
                                tone = banner.tone,
                                actionLabel = if (isStorage) {
                                    stringResource(R.string.action_retry)
                                } else {
                                    banner.actionLabel
                                },
                                onAction = {
                                    if (isStorage) onRetryStorage()
                                },
                            )
                        }

                        HeroSection(
                            uiState = uiState,
                            gutter = gutter,
                            compact = isCompactHeight,
                            killSwitchActive = killSwitchActive,
                            onConnectKeyClick = onConnectKeyClick,
                            onOpenProfiles = { onOpenSheet(ActiveSheet.PROFILES) },
                            onOpenUpdates = onOpenUpdates,
                        )
                    }

                    Column(modifier = Modifier.fillMaxWidth()) {
                        TelemetryStrip(
                            uiState = uiState,
                            gutter = gutter,
                            killSwitchActive = killSwitchActive,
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
    killSwitchActive: Boolean,
    onOpenSheet: (ActiveSheet) -> Unit,
    onHealthDotLongPress: (String) -> Unit,
) {
    val healthKind = when {
        killSwitchActive -> DotKind.DANGER
        uiState.snapshot.state == SessionState.FAILED -> DotKind.DANGER
        uiState.snapshot.inMemoryOnly -> DotKind.WARNING
        else -> DotKind.OK
    }
    val healthSummary = when {
        killSwitchActive -> stringResource(R.string.health_kill_switch)
        healthKind == DotKind.DANGER -> stringResource(
            R.string.health_session_error,
            localizedErrorReason(
                uiState.snapshot.lastErrorCode,
                uiState.snapshot.lastError.ifEmpty { stringResource(R.string.health_check_diagnostics) },
            ),
        )
        healthKind == DotKind.WARNING -> stringResource(R.string.health_memory_only)
        else -> stringResource(R.string.health_secure)
    }
    val healthA11y = stringResource(R.string.a11y_health_dot, healthSummary)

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
                .semantics { contentDescription = healthA11y }
                .padding(PmSpace.s2),
            contentAlignment = Alignment.Center,
        ) {
            PmStatusDot(kind = healthKind, size = 8.dp)
        }
        Spacer(modifier = Modifier.weight(1f))
        PmGhostButton(
            label = stringResource(R.string.top_profiles),
            active = uiState.activeSheet == ActiveSheet.PROFILES,
            onClick = { onOpenSheet(ActiveSheet.PROFILES) },
        )
        PmGhostButton(
            label = stringResource(if (isNarrow) R.string.top_diagnostics_short else R.string.top_diagnostics),
            active = uiState.activeSheet == ActiveSheet.DIAGNOSTICS,
            onClick = { onOpenSheet(ActiveSheet.DIAGNOSTICS) },
        )
        PmGhostButton(
            label = stringResource(R.string.top_settings),
            active = uiState.activeSheet == ActiveSheet.SETTINGS,
            onClick = { onOpenSheet(ActiveSheet.SETTINGS) },
        )
    }
}

@Composable
private fun HeroSection(
    uiState: ClientUiState,
    gutter: Dp,
    compact: Boolean,
    killSwitchActive: Boolean,
    onConnectKeyClick: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenUpdates: () -> Unit,
) {
    val topPad = if (compact) PmSpace.s6 else PmSpace.s8
    val gapAfterTitle = if (compact) PmSpace.s5 else PmSpace.s6
    val gapAfterMode = if (compact) PmSpace.s5 else PmSpace.s7
    val gapAfterKey = if (compact) PmSpace.s5 else PmSpace.s7
    val gapAfterState = if (compact) PmSpace.s5 else PmSpace.s5

    val profile = uiState.activeProfile
    val snap = uiState.snapshot
    val isLive = snap.state == SessionState.RUNNING
    val rateLive = isLive || snap.state == SessionState.STOPPING
    val latest = uiState.trafficHistory.lastOrNull()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = gutter)
            .padding(top = topPad, bottom = topPad),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = stringResource(R.string.hero_profile),
                style = PmType.Overline,
                maxLines = 1,
                modifier = Modifier.weight(1f),
            )
            val release = uiState.updateState.release
            if (uiState.showUpdatePill && release != null) {
                PmUpdateChip(version = release.version, onClick = onOpenUpdates)
            }
        }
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
                    text = profile?.name ?: stringResource(R.string.hero_no_profile),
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
                    text = stringResource(R.string.hero_reconnect_to_apply),
                    style = PmType.Caption.copy(color = PmColor.AccentBase),
                    maxLines = 1,
                )
            } else if (profile != null) {
                val n = profile.serverCount
                Text(
                    text = serversLabel(n),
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

        StateLine(uiState = uiState, killSwitchActive = killSwitchActive)

        Spacer(modifier = Modifier.height(gapAfterState))

        CounterRow(
            payloadTx = snap.counters.payloadTxBytes,
            payloadRx = snap.counters.payloadRxBytes,
            wireTx = snap.counters.totalWireTxBytes,
            wireRx = snap.counters.totalWireRxBytes,
            isLive = isLive,
            txRate = if (rateLive) localizedRate(latest?.txBps ?: 0.0) else null,
            rxRate = if (rateLive) localizedRate(latest?.rxBps ?: 0.0) else null,
        )

        // Live throughput sparkline: live while a session runs (flat baseline
        // until the first 1 s sample), dimmed history after it ends, hidden on
        // a fresh idle screen.
        val history = uiState.trafficHistory
        if (rateLive || (history.isNotEmpty() && snap.sessionId > 0L)) {
            Spacer(modifier = Modifier.height(PmSpace.s4))
            PmThroughputSparkline(
                samples = history,
                live = rateLive,
                a11yLabel = stringResource(
                    R.string.spark_a11y,
                    localizedRate(latest?.rxBps ?: 0.0),
                    localizedRate(latest?.txBps ?: 0.0),
                ),
            )
        }
    }
}

@Composable
private fun StateLine(uiState: ClientUiState, killSwitchActive: Boolean) {
    val snap = uiState.snapshot
    val dotKind = when {
        killSwitchActive -> DotKind.DANGER
        else -> when (snap.state) {
            SessionState.IDLE -> DotKind.UNKNOWN
            SessionState.STARTING, SessionState.STOPPING -> DotKind.DIM_CREAM
            SessionState.RUNNING -> DotKind.OK
            SessionState.FAILED -> DotKind.DANGER
        }
    }
    val stateWord = when {
        killSwitchActive && snap.state != SessionState.STARTING && snap.state != SessionState.STOPPING ->
            stringResource(R.string.state_kill_switch)
        else -> when (snap.state) {
            SessionState.IDLE -> stringResource(R.string.state_idle)
            SessionState.STARTING -> stringResource(R.string.state_connecting)
            SessionState.RUNNING -> stringResource(R.string.state_connected)
            SessionState.STOPPING -> stringResource(R.string.state_disconnecting)
            SessionState.FAILED -> stringResource(
                R.string.state_failed_reason,
                localizedErrorReason(snap.lastErrorCode, snap.lastError),
            )
        }
    }
    val isDanger = dotKind == DotKind.DANGER
    val wordColor = if (isDanger) PmColor.StatusDanger else PmColor.TextPrimary

    val rightText = when {
        killSwitchActive && snap.state != SessionState.STARTING && snap.state != SessionState.STOPPING ->
            stringResource(R.string.state_kill_switch_detail)
        else -> when (snap.state) {
            SessionState.IDLE -> stringResource(R.string.state_idle_detail, snap.mtu)
            SessionState.STARTING -> stringResource(R.string.state_starting_detail)
            SessionState.RUNNING -> Formatters.formatUptime(snap.uptimeSec)
            SessionState.STOPPING -> "—"
            SessionState.FAILED -> snap.lastErrorCode.ifEmpty { stringResource(R.string.state_error_code_fallback) }
        }
    }
    val rightStyle = when {
        killSwitchActive -> PmType.Caption
        snap.state == SessionState.RUNNING -> PmType.MonoState
        snap.state == SessionState.FAILED -> PmType.MonoSmall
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
    txRate: String? = null,
    rxRate: String? = null,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(PmSpace.s7),
    ) {
        CounterColumn(
            label = stringResource(R.string.counter_tx),
            payloadBytes = payloadTx,
            wireBytes = wireTx,
            isLive = isLive,
            rate = txRate?.let { "↑ $it" },
            rateColor = PmColor.TextSecondary,
            modifier = Modifier.weight(1f),
        )
        CounterColumn(
            label = stringResource(R.string.counter_rx),
            payloadBytes = payloadRx,
            wireBytes = wireRx,
            isLive = isLive,
            rate = rxRate?.let { "↓ $it" },
            rateColor = PmColor.AccentBase,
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
    rate: String? = null,
    rateColor: Color = PmColor.TextSecondary,
) {
    val formatted = Formatters.formatBytes(payloadBytes)
    val valueColor = if (isLive) PmColor.TextPrimary else PmColor.TextTertiary
    val unitColor = if (isLive) PmColor.TextSecondary else PmColor.TextTertiary

    Column(modifier = modifier) {
        // Overline + live rate readout (mono, tabular) on one quiet row.
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(text = label, style = PmType.Overline, maxLines = 1)
            if (rate != null) {
                Spacer(modifier = Modifier.weight(1f))
                Text(
                    text = rate,
                    style = PmType.MonoSmall.copy(color = rateColor),
                    maxLines = 1,
                    overflow = TextOverflow.Clip,
                )
            }
        }
        Spacer(modifier = Modifier.height(PmSpace.s2))
        Row(verticalAlignment = Alignment.Bottom) {
            Text(
                text = formatted.number,
                style = PmType.MonoDisplay.copy(color = valueColor),
                maxLines = 1,
            )
            Spacer(modifier = Modifier.width(4.dp))
            Text(
                text = localizedUnit(formatted.unit),
                style = PmType.MonoUnit.copy(color = unitColor),
                maxLines = 1,
                modifier = Modifier.padding(bottom = 2.dp),
            )
        }
        Spacer(modifier = Modifier.height(PmSpace.s2))
        Text(
            text = stringResource(R.string.counter_wire, localizedBytesInline(wireBytes)),
            style = PmType.MonoSmall,
            maxLines = 1,
        )
    }
}

@Composable
private fun TelemetryStrip(
    uiState: ClientUiState,
    gutter: Dp,
    killSwitchActive: Boolean,
    onOpenDiagnostics: () -> Unit,
) {
    val snap = uiState.snapshot
    val profile = uiState.activeProfile
    val isLive = snap.state == SessionState.RUNNING
    val liveColor = if (isLive) PmColor.TextPrimary else PmColor.TextTertiary

    val vpnValue = when {
        killSwitchActive -> stringResource(R.string.tel_vpn_blocked)
        isLive -> stringResource(R.string.tel_vpn_active, snap.mtu)
        else -> stringResource(R.string.tel_vpn_ready, snap.mtu)
    }
    val ipv6Word = stringResource(
        if (snap.ipv6Policy == "tunnel") R.string.tel_ipv6_tunnelled else R.string.tel_ipv6_blocked,
    )
    val dnsValue = stringResource(R.string.tel_dns_value, ipv6Word)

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
        firstServer?.cooling == true -> stringResource(R.string.server_status_cooling)
        snap.serverState == ServerHealth.OK -> stringResource(R.string.server_status_ok)
        snap.serverState == ServerHealth.DEGRADED -> stringResource(R.string.server_status_degraded)
        snap.serverState == ServerHealth.FAILED -> stringResource(R.string.server_status_failed)
        probeEntry?.reachable == true -> stringResource(R.string.server_status_ok)
        else -> stringResource(R.string.server_status_unknown)
    }

    val poolText = if (snap.counters.cutoffLimit > 0) {
        stringResource(
            R.string.tel_streams_value,
            snap.counters.activeStreams,
            snap.counters.poolConns,
            snap.counters.cutoffLimit,
        )
    } else {
        stringResource(R.string.tel_streams_value_nolimit, snap.counters.activeStreams, snap.counters.poolConns)
    }

    PmHairlineDivider()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = gutter, vertical = PmSpace.s3),
    ) {
        TelemetryRow(
            label = stringResource(R.string.tel_vpn),
            value = vpnValue,
            valueColor = if (killSwitchActive) PmColor.StatusDanger else liveColor,
        )
        TelemetryRow(label = stringResource(R.string.tel_dns), value = dnsValue, valueColor = liveColor)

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
            Text(text = stringResource(R.string.tel_server), style = PmType.Overline, maxLines = 1)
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
            Text(text = stringResource(R.string.tel_streams), style = PmType.Overline, maxLines = 1)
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
                        text = " " + stringResource(R.string.tel_streams_fail, snap.counters.failures),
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
