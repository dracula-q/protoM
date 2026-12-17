package dev.protom.client.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.R
import dev.protom.client.state.ClientUiState
import dev.protom.client.state.DiagnosticsActions
import dev.protom.client.state.DiagnosticsTab
import dev.protom.client.state.Formatters
import dev.protom.client.state.LogEntryUi
import dev.protom.client.state.ServerHealth
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsSheet(
    uiState: ClientUiState,
    gutter: Dp,
    onDismiss: () -> Unit,
    actions: DiagnosticsActions,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val profile = uiState.activeProfile
    val diag = uiState.diagnosticsState
    val snapServers = uiState.snapshot.servers

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = PmColor.SurfaceS1,
        scrimColor = PmColor.Scrim,
        tonalElevation = 0.dp,
        shape = RoundedCornerShape(topStart = PmRadius.Lg, topEnd = PmRadius.Lg),
        dragHandle = { PmSheetDragHandle() },
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .navigationBarsPadding(),
        ) {
            PmSheetHeader(
                title = stringResource(R.string.diag_title),
                gutter = gutter,
                onClose = onDismiss,
            )

            // Diagnostics | Logs: 36dp segmented track (§4.2).
            val tabs = DiagnosticsTab.entries
            val tabLabels = tabs.map { tab ->
                when (tab) {
                    DiagnosticsTab.DIAGNOSTICS -> stringResource(R.string.diag_tab_diagnostics)
                    DiagnosticsTab.LOGS -> stringResource(R.string.diag_tab_logs)
                }
            }
            PmSegmentedTrack(
                options = tabLabels,
                selectedIndex = tabs.indexOf(uiState.activeDiagnosticsTab).coerceAtLeast(0),
                onSelect = { idx -> actions.onSelectDiagnosticsTab(tabs[idx]) },
                modifier = Modifier.padding(horizontal = gutter, vertical = PmSpace.s4),
            )
            PmHairlineDivider()

            if (uiState.activeDiagnosticsTab == DiagnosticsTab.LOGS) {
                LogsPane(
                    uiState = uiState,
                    gutter = gutter,
                    actions = actions,
                    modifier = Modifier.weight(1f),
                )
            } else {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = gutter)
                        .padding(top = PmSpace.s5, bottom = PmSpace.s7),
                ) {
                    Text(text = stringResource(R.string.diag_servers), style = PmType.Overline, maxLines = 1)
                    Spacer(modifier = Modifier.height(PmSpace.s3))

                    if (profile == null || profile.serverCount == 0) {
                        Text(
                            text = stringResource(R.string.diag_no_profile),
                            style = PmType.Caption,
                        )
                    } else {
                        for (idx in 0 until profile.serverCount) {
                            val snapSrv = snapServers.getOrNull(idx)
                            val probeRes = diag.probeResults[idx]
                            val isProbing = idx in diag.probingIndices
                            val isSelected = diag.selectedServerIndex == idx
                            val fallbackName = stringResource(R.string.diag_server_fallback, idx + 1)
                            val displayName = profile.serverNames.getOrElse(idx) { fallbackName }

                            val dotKind = when {
                                snapSrv?.cooling == true -> DotKind.WARNING
                                probeRes != null -> if (probeRes.reachable) DotKind.OK else DotKind.DANGER
                                snapSrv?.state == ServerHealth.OK -> DotKind.OK
                                snapSrv?.state == ServerHealth.FAILED -> DotKind.DANGER
                                else -> DotKind.UNKNOWN
                            }

                            val unknownLatency = "—"
                            val latencyText = when {
                                isProbing -> "···"
                                snapSrv?.cooling == true -> stringResource(R.string.diag_cooling)
                                probeRes != null && probeRes.reachable -> Formatters.formatLatency(probeRes.latencyMs)
                                probeRes != null && !probeRes.reachable -> {
                                    if (probeRes.error.lowercase().contains("timeout")) {
                                        stringResource(R.string.diag_timeout)
                                    } else {
                                        stringResource(R.string.diag_fail)
                                    }
                                }
                                snapSrv != null && snapSrv.latencyMs > 0L -> Formatters.formatLatency(snapSrv.latencyMs)
                                else -> unknownLatency
                            }

                            val latencyColor = when {
                                isProbing -> PmColor.TextTertiary
                                snapSrv?.cooling == true -> PmColor.StatusWarning
                                probeRes != null && !probeRes.reachable -> PmColor.StatusDanger
                                latencyText == unknownLatency -> PmColor.TextTertiary
                                else -> PmColor.TextPrimary
                            }

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(PmSize.ServerRowHeight)
                                    .clickable(
                                        interactionSource = remember { MutableInteractionSource() },
                                        indication = null,
                                        role = Role.Button,
                                        onClick = { actions.onSelectServer(idx) },
                                    ),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .width(2.dp)
                                        .height(24.dp)
                                        .background(if (isSelected) PmColor.AccentBase else PmColor.SurfaceS1)
                                )
                                Spacer(modifier = Modifier.width(PmSpace.s3))
                                PmStatusDot(kind = dotKind, size = 6.dp)
                                Spacer(modifier = Modifier.width(PmSpace.s3))
                                Text(
                                    text = displayName,
                                    style = PmType.Body,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                Spacer(modifier = Modifier.width(PmSpace.s3))
                                Text(
                                    text = "#${idx + 1}",
                                    style = PmType.MonoSmall,
                                    maxLines = 1,
                                )
                                Spacer(modifier = Modifier.weight(1f))
                                Text(
                                    text = latencyText,
                                    style = PmType.MonoBody.copy(color = latencyColor),
                                    maxLines = 1,
                                )
                                Spacer(modifier = Modifier.width(PmSpace.s2))
                                PmGhostButton(
                                    label = stringResource(R.string.diag_probe),
                                    enabled = !isProbing,
                                    onClick = { actions.onProbeServer(idx) },
                                )
                            }
                            if (idx < profile.serverCount - 1) {
                                PmHairlineDivider()
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(PmSpace.s7))
                    Text(text = stringResource(R.string.diag_full), style = PmType.Overline, maxLines = 1)
                    Spacer(modifier = Modifier.height(PmSpace.s3))
                    Text(
                        text = stringResource(R.string.diag_full_caption),
                        style = PmType.Caption,
                    )
                    Spacer(modifier = Modifier.height(PmSpace.s4))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        PmOutlineButton(
                            label = stringResource(if (diag.diagnoseRunning) R.string.action_cancel else R.string.diag_run),
                            enabled = profile != null && profile.serverCount > 0,
                            onClick = actions.onRunOrCancelDiagnose,
                        )
                        Spacer(modifier = Modifier.weight(1f))
                        if (diag.diagnoseRunning) {
                            Text(
                                text = "${diag.diagnoseStep}/${diag.diagnoseTotal} ${diag.diagnoseStepLabel}",
                                style = PmType.MonoSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    if (diag.diagnoseRunning) {
                        Spacer(modifier = Modifier.height(PmSpace.s3))
                        val frac = if (diag.diagnoseTotal > 0) {
                            diag.diagnoseStep.toFloat() / diag.diagnoseTotal.toFloat()
                        } else {
                            0f
                        }
                        PmProgressBar(progress = frac)
                    }

                    // The report is a technical, column-aligned artifact (same labels as the
                    // desktop/core report), so only its values are localized.
                    val readyWord = stringResource(R.string.diag_report_ready)
                    val reportText = diag.diagnoseReport.ifEmpty {
                        buildString {
                            appendLine("client     ${uiState.versionLabel} · android/${uiState.abiLabel}")
                            if (uiState.snapshot.sessionId > 0L) {
                                appendLine("session    ${uiState.snapshot.sessionId}")
                            }
                            append("status     $readyWord")
                        }
                    }

                    Spacer(modifier = Modifier.height(PmSpace.s4))
                    val wellShape = RoundedCornerShape(PmRadius.Md)
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 280.dp)
                            .clip(wellShape)
                            .background(PmColor.BgBase)
                            .border(1.dp, PmColor.LineDefault, wellShape)
                            .verticalScroll(rememberScrollState())
                            .padding(horizontal = PmSpace.s5, vertical = PmSpace.s4),
                    ) {
                        val annotated = remember(reportText) {
                            buildAnnotatedString {
                                val lines = reportText.split("\n")
                                lines.forEachIndexed { i, line ->
                                    val color = when {
                                        line.trimEnd().endsWith("FAIL") -> PmColor.StatusDanger
                                        line.trimEnd().endsWith("CANCELLED") -> PmColor.StatusWarning
                                        else -> PmColor.TextPrimary
                                    }
                                    withStyle(SpanStyle(color = color)) { append(line) }
                                    if (i < lines.lastIndex) append("\n")
                                }
                            }
                        }
                        Text(
                            text = annotated,
                            style = PmType.MonoReport,
                        )
                    }

                    Spacer(modifier = Modifier.height(PmSpace.s3))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.diag_privacy),
                            style = PmType.Caption,
                            modifier = Modifier.weight(1f),
                        )
                        PmGhostButton(
                            label = stringResource(R.string.action_copy),
                            enabled = diag.diagnoseReport.isNotEmpty(),
                            onClick = { actions.onCopyReport(diag.diagnoseReport) },
                        )
                    }

                    // Diagnostic bundle: report + session state + redacted logs, 1 tap.
                    Spacer(modifier = Modifier.height(PmSpace.s7))
                    Text(text = stringResource(R.string.diag_bundle), style = PmType.Overline, maxLines = 1)
                    Spacer(modifier = Modifier.height(PmSpace.s3))
                    Text(text = stringResource(R.string.diag_bundle_caption), style = PmType.Caption)
                    Spacer(modifier = Modifier.height(PmSpace.s4))
                    PmOutlineButton(
                        label = stringResource(R.string.action_export_bundle),
                        onClick = actions.onExportDiagnosticBundle,
                    )
                }
            }
        }
    }
}

private val LOG_LEVELS = listOf("", "info", "warn", "error")

/**
 * Logs tab: compact level strip + filter input, a monospace log well (time,
 * semantic level tag, component, redacted message) that tails new entries,
 * and a pinned footer with Export bundle / Copy / Clear.
 */
@Composable
private fun LogsPane(
    uiState: ClientUiState,
    gutter: Dp,
    actions: DiagnosticsActions,
    modifier: Modifier = Modifier,
) {
    val level = uiState.logLevelFilter.trim().lowercase(Locale.ROOT)
    val query = uiState.logQuery.trim()
    val filtered = level.isNotEmpty() || query.isNotEmpty()
    // The view model already filters via the controller; repeating it here
    // keeps the list in sync with every keystroke before the refresh lands.
    val entries = remember(uiState.logs, level, query) {
        uiState.logs.filter { e ->
            (level.isEmpty() || UiFormat.logLevel(e.level) == level) &&
                (query.isEmpty() || e.component.contains(query, ignoreCase = true) || e.message.contains(query, ignoreCase = true))
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = gutter),
    ) {
        Spacer(modifier = Modifier.height(PmSpace.s4))
        val levelLabels = listOf(
            stringResource(R.string.log_filter_all),
            stringResource(R.string.log_filter_info),
            stringResource(R.string.log_filter_warn),
            stringResource(R.string.log_filter_error),
        )
        PmSegmentedTrack(
            options = levelLabels,
            selectedIndex = LOG_LEVELS.indexOf(level).coerceAtLeast(0),
            onSelect = { idx -> actions.onSetLogLevelFilter(LOG_LEVELS[idx]) },
            weights = levelLabels.map { it.length + 4f },
        )
        Spacer(modifier = Modifier.height(PmSpace.s3))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmTextInput(
                value = uiState.logQuery,
                onValueChange = actions.onSetLogQuery,
                placeholder = stringResource(R.string.log_filter_hint),
                mono = true,
                imeAction = ImeAction.Search,
                modifier = Modifier.weight(1f),
            )
            Spacer(modifier = Modifier.width(PmSpace.s4))
            Text(
                text = logEntriesLabel(entries.size),
                style = PmType.MonoSmall,
                maxLines = 1,
            )
        }
        Spacer(modifier = Modifier.height(PmSpace.s4))

        val wellShape = RoundedCornerShape(PmRadius.Md)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clip(wellShape)
                .background(PmColor.BgBase)
                .border(1.dp, PmColor.LineDefault, wellShape),
        ) {
            if (entries.isEmpty()) {
                Text(
                    text = stringResource(if (filtered) R.string.log_no_match else R.string.log_empty),
                    style = PmType.Caption.copy(color = PmColor.TextTertiary),
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(PmSpace.s5),
                )
            } else {
                val listState = rememberLazyListState()
                var seenCount by remember { mutableIntStateOf(0) }
                // Tail new entries only while the reader is already at the end;
                // jumps are instant (no animated scroll), so it stays calm.
                LaunchedEffect(entries.size, entries.lastOrNull()?.seq) {
                    val lastVisible = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
                    if (seenCount == 0 || lastVisible >= seenCount - 1) {
                        listState.scrollToItem(entries.lastIndex)
                    }
                    seenCount = entries.size
                }
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = PmSpace.s4, vertical = PmSpace.s2),
                ) {
                    itemsIndexed(entries) { i, e ->
                        LogRow(entry = e)
                        if (i < entries.lastIndex) PmHairlineDivider()
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(PmSpace.s4))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = PmSpace.s4),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmOutlineButton(
                label = stringResource(R.string.action_export_bundle),
                onClick = actions.onExportDiagnosticBundle,
            )
            Spacer(modifier = Modifier.weight(1f))
            PmGhostButton(
                label = stringResource(R.string.action_copy),
                enabled = entries.isNotEmpty(),
                onClick = actions.onCopyLogs,
            )
            PmGhostButton(
                label = stringResource(R.string.action_clear),
                enabled = uiState.logs.isNotEmpty(),
                onClick = actions.onClearLogs,
            )
        }
    }
}

/** `15:04:05  WARN   engine` over the redacted message (≤ 4 lines). */
@Composable
private fun LogRow(entry: LogEntryUi) {
    val levelColor = when (UiFormat.logLevel(entry.level)) {
        "warn" -> PmColor.StatusWarning
        "error" -> PmColor.StatusDanger
        else -> PmColor.TextSecondary
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(text = UiFormat.logClock(entry.time), style = PmType.MonoSmall, maxLines = 1)
            Spacer(modifier = Modifier.width(PmSpace.s3))
            Text(
                text = UiFormat.logLevelTag(entry.level),
                style = PmType.MonoSmall.copy(color = levelColor),
                maxLines = 1,
            )
            Spacer(modifier = Modifier.width(PmSpace.s3))
            Text(
                text = UiFormat.redactLogText(entry.component),
                style = PmType.MonoSmall.copy(color = PmColor.TextSecondary),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(modifier = Modifier.height(PmSpace.s1))
        Text(
            text = UiFormat.redactLogText(entry.message),
            style = PmType.MonoReport,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
