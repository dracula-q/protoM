package dev.protom.client.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.R
import dev.protom.client.state.ClientUiState
import dev.protom.client.state.ImportUiState
import dev.protom.client.state.ProfileMetaUi
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfilesSheet(
    uiState: ClientUiState,
    gutter: Dp,
    onDismiss: () -> Unit,
    onSelectProfile: (String) -> Unit,
    onRenameProfile: (String, String) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onPasteFromClipboard: () -> Unit,
    onOpenFile: () -> Unit,
    onClearImport: () -> Unit,
    onExternalAckChange: (Boolean) -> Unit,
    onConfirmMemoryOnlyImport: () -> Unit,
    onCommitImport: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var expandedOverflowId by remember { mutableStateOf<String?>(null) }
    var renamingId by remember { mutableStateOf<String?>(null) }
    var renameDraft by remember { mutableStateOf("") }
    var confirmingDeleteId by remember { mutableStateOf<String?>(null) }

    // Inline delete confirmation auto-reverts after 5 s (§4.3).
    LaunchedEffect(confirmingDeleteId) {
        if (confirmingDeleteId != null) {
            delay(5_000L)
            confirmingDeleteId = null
        }
    }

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
                .imePadding()
                .navigationBarsPadding(),
        ) {
            PmSheetHeader(
                title = stringResource(R.string.profiles_title),
                count = uiState.profiles.size,
                gutter = gutter,
                onClose = onDismiss,
            )

            // Scrollable profile list.
            if (uiState.profiles.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = gutter, vertical = PmSpace.s8),
                ) {
                    Text(text = stringResource(R.string.profiles_empty), style = PmType.Caption)
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false),
                ) {
                    itemsIndexed(uiState.profiles, key = { _, p -> p.id }) { idx, profile ->
                        val isActive = profile.id == uiState.activeProfile?.id
                        val isRunningThis = uiState.isSessionActive && uiState.snapshot.profileId == profile.id

                        ProfileRowItem(
                            profile = profile,
                            isActive = isActive,
                            isRunningThis = isRunningThis,
                            gutter = gutter,
                            showOverflowMenu = expandedOverflowId == profile.id,
                            isRenaming = renamingId == profile.id,
                            renameDraft = renameDraft,
                            isConfirmingDelete = confirmingDeleteId == profile.id,
                            onTapRow = {
                                expandedOverflowId = null
                                confirmingDeleteId = null
                                onSelectProfile(profile.id)
                            },
                            onToggleOverflow = {
                                confirmingDeleteId = null
                                renamingId = null
                                expandedOverflowId = if (expandedOverflowId == profile.id) null else profile.id
                            },
                            onStartRename = {
                                expandedOverflowId = null
                                confirmingDeleteId = null
                                renamingId = profile.id
                                renameDraft = profile.name
                            },
                            onRenameDraftChange = { renameDraft = it },
                            onCommitRename = {
                                val target = renameDraft.trim()
                                if (target.isNotEmpty()) {
                                    onRenameProfile(profile.id, target)
                                }
                                renamingId = null
                            },
                            onCancelRename = { renamingId = null },
                            onRequestDelete = {
                                expandedOverflowId = null
                                confirmingDeleteId = profile.id
                            },
                            onCancelDelete = { confirmingDeleteId = null },
                            onConfirmDelete = {
                                confirmingDeleteId = null
                                onDeleteProfile(profile.id)
                            },
                        )
                        if (idx < uiState.profiles.lastIndex) {
                            PmHairlineDivider(modifier = Modifier.padding(start = gutter))
                        }
                    }
                }
            }

            PmHairlineDivider()

            ImportPanel(
                importState = uiState.importState,
                gutter = gutter,
                onPasteFromClipboard = onPasteFromClipboard,
                onOpenFile = onOpenFile,
                onClear = onClearImport,
                onExternalAckChange = onExternalAckChange,
                onConfirmMemoryOnly = onConfirmMemoryOnlyImport,
                onCommitImport = onCommitImport,
            )
        }
    }
}

@Composable
private fun ProfileRowItem(
    profile: ProfileMetaUi,
    isActive: Boolean,
    isRunningThis: Boolean,
    gutter: Dp,
    showOverflowMenu: Boolean,
    isRenaming: Boolean,
    renameDraft: String,
    isConfirmingDelete: Boolean,
    onTapRow: () -> Unit,
    onToggleOverflow: () -> Unit,
    onStartRename: () -> Unit,
    onRenameDraftChange: (String) -> Unit,
    onCommitRename: () -> Unit,
    onCancelRename: () -> Unit,
    onRequestDelete: () -> Unit,
    onCancelDelete: () -> Unit,
    onConfirmDelete: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        if (isConfirmingDelete) {
            // Inline destructive confirmation — zero modal dialogs (§4.3).
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = PmSize.ProfileRowHeight)
                    .padding(horizontal = gutter, vertical = PmSpace.s3),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.profile_delete_confirm, profile.name),
                    style = PmType.Body,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(PmSpace.s3))
                PmGhostButton(label = stringResource(R.string.action_cancel), onClick = onCancelDelete)
                Spacer(modifier = Modifier.width(PmSpace.s2))
                PmDestructiveButton(label = stringResource(R.string.action_delete), onClick = onConfirmDelete)
            }
        } else if (isRenaming) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = PmSize.ProfileRowHeight)
                    .padding(horizontal = gutter, vertical = PmSpace.s3),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val inputShape = RoundedCornerShape(PmRadius.Md)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(PmSize.InputHeight)
                        .clip(inputShape)
                        .background(PmColor.BgBase)
                        .border(1.dp, PmColor.AccentBase, inputShape)
                        .padding(horizontal = PmSpace.s4),
                    contentAlignment = Alignment.CenterStart,
                ) {
                    BasicTextField(
                        value = renameDraft,
                        onValueChange = onRenameDraftChange,
                        singleLine = true,
                        textStyle = PmType.Body,
                        cursorBrush = SolidColor(PmColor.AccentBase),
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { onCommitRename() }),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Spacer(modifier = Modifier.width(PmSpace.s2))
                PmGhostButton(
                    label = stringResource(R.string.action_save),
                    tint = PmColor.AccentBase,
                    onClick = onCommitRename,
                )
                PmGhostButton(label = stringResource(R.string.action_cancel), onClick = onCancelRename)
            }
        } else {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = PmSize.ProfileRowHeight)
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        role = Role.Button,
                        onClick = onTapRow,
                    )
                    .padding(start = gutter, end = (gutter - 8.dp).coerceAtLeast(8.dp)),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                PmStatusDot(
                    kind = if (isActive) DotKind.OK else DotKind.UNKNOWN,
                    size = 6.dp,
                )
                Spacer(modifier = Modifier.width(PmSpace.s4))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.name,
                        style = PmType.Body,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val srvLabel = serversLabel(profile.serverCount)
                    val baseMeta = if (profile.subscriptionId.isNotEmpty()) {
                        "$srvLabel · ${profile.balanceMode} · ${stringResource(R.string.profile_from_subscription)}"
                    } else {
                        "$srvLabel · ${profile.balanceMode}"
                    }
                    val metaText = if (isRunningThis) {
                        "$baseMeta · ${stringResource(R.string.profile_disconnect_to_delete)}"
                    } else {
                        baseMeta
                    }
                    Text(
                        text = metaText,
                        style = PmType.MonoSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Box(
                    modifier = Modifier
                        .defaultMinSize(minWidth = PmSize.TouchTargetMin, minHeight = PmSize.TouchTargetMin)
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            role = Role.Button,
                            onClick = onToggleOverflow,
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    OverflowDotsGlyph(tint = PmColor.TextSecondary)
                }
            }

            if (showOverflowMenu) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = gutter + 18.dp, end = gutter, bottom = PmSpace.s3),
                    horizontalArrangement = Arrangement.spacedBy(PmSpace.s2),
                ) {
                    if (!isActive) {
                        PmGhostButton(
                            label = stringResource(R.string.action_set_active),
                            tint = PmColor.AccentBase,
                            onClick = onTapRow,
                        )
                    }
                    PmGhostButton(label = stringResource(R.string.action_rename), onClick = onStartRename)
                    PmDestructiveButton(
                        label = stringResource(R.string.action_delete),
                        enabled = !isRunningThis,
                        onClick = onRequestDelete,
                    )
                }
            }
        }
    }
}

/**
 * Write-only profile import panel (§5.5 & §6):
 * NEVER renders raw links, keys, or JSON text.
 */
@Composable
private fun ImportPanel(
    importState: ImportUiState,
    gutter: Dp,
    onPasteFromClipboard: () -> Unit,
    onOpenFile: () -> Unit,
    onClear: () -> Unit,
    onExternalAckChange: (Boolean) -> Unit,
    onConfirmMemoryOnly: () -> Unit,
    onCommitImport: () -> Unit,
) {
    val valResult = importState.validation
    val hasError = valResult != null && !valResult.valid && !importState.requiresExternalAck
    val wellShape = RoundedCornerShape(PmRadius.Md)
    val wellBorder = when {
        hasError -> PmColor.StatusDanger
        importState.hasBuffer -> PmColor.LineStrong
        else -> PmColor.LineDefault
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = gutter, vertical = PmSpace.s6),
    ) {
        Text(text = stringResource(R.string.import_overline), style = PmType.Overline, maxLines = 1)
        Spacer(modifier = Modifier.height(PmSpace.s3))

        // Write-only paste well: displays ONLY count + size summary, NEVER raw secrets.
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 88.dp)
                .clip(wellShape)
                .background(PmColor.BgBase)
                .border(1.dp, wellBorder, wellShape)
                .padding(PmSpace.s4),
        ) {
            if (!importState.hasBuffer || importState.summary == null) {
                Text(
                    text = stringResource(R.string.import_placeholder),
                    style = PmType.Body.copy(color = PmColor.TextTertiary),
                )
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    PmStatusDot(
                        kind = if (hasError) DotKind.DANGER else DotKind.OK,
                        size = 6.dp,
                    )
                    Spacer(modifier = Modifier.width(PmSpace.s3))
                    val summary = importState.summary
                    val summaryLabel = if (summary.format == "json") {
                        stringResource(R.string.import_client_json)
                    } else {
                        linksLabel(summary.count)
                    }
                    Text(
                        text = stringResource(R.string.import_held_in_memory, summaryLabel, summary.sizeText),
                        style = PmType.Body,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                }
                PmGhostButton(
                    label = stringResource(R.string.action_clear),
                    enabled = !importState.importing,
                    onClick = onClear,
                    modifier = Modifier.align(Alignment.BottomEnd),
                )
            }
        }

        // Inline offline validation status line.
        if (valResult != null) {
            Spacer(modifier = Modifier.height(PmSpace.s3))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val dot = when {
                    valResult.valid -> DotKind.OK
                    importState.requiresExternalAck -> DotKind.WARNING
                    else -> DotKind.DANGER
                }
                PmStatusDot(kind = dot, size = 6.dp)
                Spacer(modifier = Modifier.width(PmSpace.s3))
                val lineText = when {
                    valResult.valid -> stringResource(
                        R.string.import_valid,
                        serversLabel(valResult.serverCount),
                        valResult.balanceMode.ifEmpty { "site" },
                    )
                    importState.requiresExternalAck -> stringResource(R.string.import_needs_ack)
                    else -> {
                        val fieldSuffix = if (valResult.field.isNotEmpty()) " · ${valResult.field}" else ""
                        "${valResult.message.ifEmpty { stringResource(R.string.import_invalid) }}$fieldSuffix"
                    }
                }
                val textColor = when {
                    valResult.valid -> PmColor.TextSecondary
                    importState.requiresExternalAck -> PmColor.StatusWarning
                    else -> PmColor.StatusDanger
                }
                Text(
                    text = lineText,
                    style = PmType.Caption.copy(color = textColor),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        // Required acknowledgement for non-loopback listen address (§5.5).
        if (importState.requiresExternalAck) {
            Spacer(modifier = Modifier.height(PmSpace.s3))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                PmCheckbox(
                    checked = importState.externalAckChecked,
                    onCheckedChange = onExternalAckChange,
                )
                Spacer(modifier = Modifier.width(PmSpace.s2))
                Text(
                    text = stringResource(
                        R.string.import_allow_external,
                        importState.externalListenAddress.ifEmpty { stringResource(R.string.import_external_fallback) },
                    ),
                    style = PmType.Caption.copy(color = PmColor.TextPrimary),
                    modifier = Modifier.weight(1f),
                )
            }
            if (importState.externalWithoutAuth) {
                Text(
                    text = stringResource(R.string.import_no_auth_warning),
                    style = PmType.Caption.copy(color = PmColor.StatusWarning),
                    modifier = Modifier.padding(start = PmSpace.s7, top = PmSpace.s1),
                )
            }
        }

        // Explicit non-silent memory-only storage confirmation (§6 rule 4).
        if (importState.hasBuffer && importState.pendingMemoryOnlyConfirm) {
            Spacer(modifier = Modifier.height(PmSpace.s4))
            Text(
                text = stringResource(R.string.import_memory_only_warning),
                style = PmType.Caption.copy(color = PmColor.StatusWarning),
            )
            Spacer(modifier = Modifier.height(PmSpace.s3))
            Row(horizontalArrangement = Arrangement.spacedBy(PmSpace.s3)) {
                PmOutlineButton(
                    label = stringResource(R.string.import_keep_in_memory),
                    onClick = onConfirmMemoryOnly,
                )
                PmGhostButton(label = stringResource(R.string.action_cancel), onClick = onClear)
            }
        }

        Spacer(modifier = Modifier.height(PmSpace.s4))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmOutlineButton(
                label = stringResource(R.string.action_paste),
                enabled = !importState.importing,
                onClick = onPasteFromClipboard,
            )
            Spacer(modifier = Modifier.width(PmSpace.s2))
            PmGhostButton(
                label = stringResource(R.string.action_open_file),
                enabled = !importState.importing,
                onClick = onOpenFile,
            )
            Spacer(modifier = Modifier.weight(1f))
            PmSmallPrimaryButton(
                label = stringResource(if (importState.importing) R.string.action_importing else R.string.action_import),
                enabled = importState.canImport && !importState.pendingMemoryOnlyConfirm,
                onClick = onCommitImport,
            )
        }
    }
}
