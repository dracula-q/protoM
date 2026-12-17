package dev.protom.client.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.state.ClientUiState
import dev.protom.client.state.Formatters
import dev.protom.client.state.ServerHealth

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsSheet(
    uiState: ClientUiState,
    gutter: Dp,
    onDismiss: () -> Unit,
    onSelectServer: (Int) -> Unit,
    onProbeServer: (Int) -> Unit,
    onRunOrCancelDiagnose: () -> Unit,
    onCopyReport: (String) -> Unit,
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
                .fillMaxWidth()
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState()),
        ) {
            PmSheetHeader(
                title = "Diagnostics",
                gutter = gutter,
                onClose = onDismiss,
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = gutter)
                    .padding(top = PmSpace.s7, bottom = PmSpace.s7),
            ) {
                Text(text = "SERVERS", style = PmType.Overline, maxLines = 1)
                Spacer(modifier = Modifier.height(PmSpace.s3))

                if (profile == null || profile.serverCount == 0) {
                    Text(
                        text = "Import a profile to probe servers.",
                        style = PmType.Caption,
                    )
                } else {
                    for (idx in 0 until profile.serverCount) {
                        val snapSrv = snapServers.getOrNull(idx)
                        val probeRes = diag.probeResults[idx]
                        val isProbing = idx in diag.probingIndices
                        val isSelected = diag.selectedServerIndex == idx
                        val displayName = profile.serverNames.getOrElse(idx) { "server-${idx + 1}" }

                        val dotKind = when {
                            snapSrv?.cooling == true -> DotKind.WARNING
                            probeRes != null -> if (probeRes.reachable) DotKind.OK else DotKind.DANGER
                            snapSrv?.state == ServerHealth.OK -> DotKind.OK
                            snapSrv?.state == ServerHealth.FAILED -> DotKind.DANGER
                            else -> DotKind.UNKNOWN
                        }

                        val latencyText = when {
                            isProbing -> "···"
                            snapSrv?.cooling == true -> "cooling"
                            probeRes != null && probeRes.reachable -> Formatters.formatLatency(probeRes.latencyMs)
                            probeRes != null && !probeRes.reachable -> {
                                if (probeRes.error.lowercase().contains("timeout")) "timeout" else "fail"
                            }
                            snapSrv != null && snapSrv.latencyMs > 0L -> Formatters.formatLatency(snapSrv.latencyMs)
                            else -> "—"
                        }

                        val latencyColor = when {
                            isProbing -> PmColor.TextTertiary
                            snapSrv?.cooling == true -> PmColor.StatusWarning
                            probeRes != null && !probeRes.reachable -> PmColor.StatusDanger
                            latencyText == "—" -> PmColor.TextTertiary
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
                                    onClick = { onSelectServer(idx) },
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
                                label = "Probe",
                                enabled = !isProbing,
                                onClick = { onProbeServer(idx) },
                            )
                        }
                        if (idx < profile.serverCount - 1) {
                            PmHairlineDivider()
                        }
                    }
                }

                Spacer(modifier = Modifier.height(PmSpace.s7))
                Text(text = "FULL DIAGNOSE", style = PmType.Overline, maxLines = 1)
                Spacer(modifier = Modifier.height(PmSpace.s3))
                Text(
                    text = "Sends test data through the selected server. Takes up to 30 s.",
                    style = PmType.Caption,
                )
                Spacer(modifier = Modifier.height(PmSpace.s4))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    PmOutlineButton(
                        label = if (diag.diagnoseRunning) "Cancel" else "Run diagnose",
                        enabled = profile != null && profile.serverCount > 0,
                        onClick = onRunOrCancelDiagnose,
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

                val reportText = diag.diagnoseReport.ifEmpty {
                    buildString {
                        appendLine("client     ${uiState.versionLabel} · android/${uiState.abiLabel}")
                        if (uiState.snapshot.sessionId > 0L) {
                            appendLine("session    ${uiState.snapshot.sessionId}")
                        }
                        append("status     ready")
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
                        text = "No addresses, keys or links included.",
                        style = PmType.Caption,
                        modifier = Modifier.weight(1f),
                    )
                    PmGhostButton(
                        label = "Copy",
                        enabled = diag.diagnoseReport.isNotEmpty(),
                        onClick = { onCopyReport(diag.diagnoseReport) },
                    )
                }
            }
        }
    }
}
