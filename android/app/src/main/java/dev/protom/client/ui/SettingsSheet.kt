package dev.protom.client.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.protom.client.R
import dev.protom.client.state.ClientUiState
import dev.protom.client.state.Formatters
import dev.protom.client.state.InstalledAppInfo
import dev.protom.client.state.ReleaseInfoUi
import dev.protom.client.state.SettingsActions
import dev.protom.client.state.SettingsTab
import dev.protom.client.state.SettingsUi
import dev.protom.client.state.SplitTunnelMode
import dev.protom.client.state.SplitTunnelUi
import dev.protom.client.state.SubscriptionUi
import dev.protom.client.state.UpdateUiState
import kotlinx.coroutines.delay
import java.util.Locale

private val LANGUAGE_CODES = listOf("auto", "en", "ru")
private val SPLIT_MODES = listOf(SplitTunnelMode.DISABLED, SplitTunnelMode.EXCLUDE, SplitTunnelMode.INCLUDE)
private val SUB_INTERVALS_HOURS = listOf(6, 12, 24, 72)

/**
 * Full-height Settings sheet (§5.4): header, a 36dp segmented tab track and a
 * scrolling body per section. Stateless apart from transient form drafts:
 * everything persistent comes from [uiState] and goes out through [actions].
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsSheet(
    uiState: ClientUiState,
    gutter: Dp,
    onDismiss: () -> Unit,
    actions: SettingsActions,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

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
                title = stringResource(R.string.settings_title),
                gutter = gutter,
                onClose = onDismiss,
            )

            val tabs = SettingsTab.entries
            val tabLabels = tabs.map { tab ->
                when (tab) {
                    SettingsTab.GENERAL -> stringResource(R.string.settings_tab_general)
                    SettingsTab.NETWORK -> stringResource(R.string.settings_tab_network)
                    SettingsTab.SUBSCRIPTIONS -> stringResource(R.string.settings_tab_subscriptions)
                    SettingsTab.UPDATES -> stringResource(R.string.settings_tab_updates)
                }
            }
            PmSegmentedTrack(
                options = tabLabels,
                selectedIndex = tabs.indexOf(uiState.activeSettingsTab).coerceAtLeast(0),
                onSelect = { idx -> actions.onSelectTab(tabs[idx]) },
                weights = tabLabels.map { it.length + 6f },
                modifier = Modifier.padding(horizontal = gutter, vertical = PmSpace.s4),
            )
            PmHairlineDivider()

            key(uiState.activeSettingsTab) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = gutter)
                        .padding(bottom = PmSpace.s8),
                ) {
                    when (uiState.activeSettingsTab) {
                        SettingsTab.GENERAL -> GeneralSection(settings = uiState.settings, actions = actions)
                        SettingsTab.NETWORK -> NetworkSection(uiState = uiState, actions = actions)
                        SettingsTab.SUBSCRIPTIONS -> SubscriptionsSection(uiState = uiState, actions = actions)
                        SettingsTab.UPDATES -> UpdatesSection(
                            settings = uiState.settings,
                            update = uiState.updateState,
                            actions = actions,
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// General
// ---------------------------------------------------------------------------

@Composable
private fun ColumnScope.GeneralSection(settings: SettingsUi, actions: SettingsActions) {
    PmOverline(text = stringResource(R.string.settings_language))
    PmSegmentedTrack(
        options = listOf(
            stringResource(R.string.language_auto),
            stringResource(R.string.language_english),
            stringResource(R.string.language_russian),
        ),
        selectedIndex = LANGUAGE_CODES.indexOf(settings.language.lowercase(Locale.ROOT)).coerceAtLeast(0),
        onSelect = { idx -> actions.onSetLanguage(LANGUAGE_CODES[idx]) },
    )
    Spacer(modifier = Modifier.height(PmSpace.s2))
    Text(text = stringResource(R.string.language_caption), style = PmType.Caption)

    PmOverline(text = stringResource(R.string.settings_startup))
    PmToggleRow(
        title = stringResource(R.string.setting_start_on_boot),
        caption = stringResource(R.string.setting_start_on_boot_caption),
        checked = settings.startOnBoot,
        onCheckedChange = actions.onSetStartOnBoot,
    )
    PmHairlineDivider()
    PmToggleRow(
        title = stringResource(R.string.setting_auto_connect),
        caption = stringResource(R.string.setting_auto_connect_caption),
        checked = settings.autoConnect,
        onCheckedChange = actions.onSetAutoConnect,
    )
}

// ---------------------------------------------------------------------------
// Network & security
// ---------------------------------------------------------------------------

@Composable
private fun ColumnScope.NetworkSection(uiState: ClientUiState, actions: SettingsActions) {
    val settings = uiState.settings
    val killSwitchActive = uiState.killSwitchActive || uiState.snapshot.killSwitchActive

    PmOverline(text = stringResource(R.string.settings_kill_switch_section))
    PmToggleRow(
        title = stringResource(R.string.setting_kill_switch),
        caption = stringResource(R.string.setting_kill_switch_caption),
        checked = settings.killSwitch,
        onCheckedChange = actions.onSetKillSwitch,
    )
    if (killSwitchActive) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = PmSpace.s3),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmStatusWord(
                kind = DotKind.DANGER,
                text = stringResource(R.string.kill_switch_engaged),
                modifier = Modifier.weight(1f),
            )
            Spacer(modifier = Modifier.width(PmSpace.s3))
            PmDestructiveButton(
                label = stringResource(R.string.action_disengage),
                onClick = actions.onDisengageKillSwitch,
            )
        }
    }
    PmHairlineDivider()
    PmActionRow(
        title = stringResource(R.string.setting_system_vpn),
        caption = stringResource(R.string.setting_system_vpn_caption),
        actionLabel = stringResource(R.string.action_open),
        onClick = actions.onOpenSystemVpnSettings,
    )

    PmOverline(text = stringResource(R.string.settings_split_section))
    SplitTunnelEditor(
        split = settings.splitTunnel,
        sessionActive = uiState.isSessionActive,
        installedApps = uiState.installedApps,
        loadingApps = uiState.loadingInstalledApps,
        onSave = actions.onSaveSplitTunnel,
        onRefreshApps = actions.onRefreshInstalledApps,
    )
}

@Composable
private fun SplitTunnelEditor(
    split: SplitTunnelUi,
    sessionActive: Boolean,
    installedApps: List<InstalledAppInfo>,
    loadingApps: Boolean,
    onSave: (SplitTunnelUi) -> Unit,
    onRefreshApps: () -> Unit,
) {
    // Always edit against the latest persisted value so quick successive edits compose.
    val current by rememberUpdatedState(split)

    val modeLabels = listOf(
        stringResource(R.string.split_off),
        stringResource(R.string.split_exclude),
        stringResource(R.string.split_include),
    )
    PmSegmentedTrack(
        options = modeLabels,
        selectedIndex = SPLIT_MODES.indexOf(split.mode).coerceAtLeast(0),
        onSelect = { idx -> onSave(current.copy(mode = SPLIT_MODES[idx])) },
        weights = modeLabels.map { it.length + 6f },
    )
    Spacer(modifier = Modifier.height(PmSpace.s2))
    Text(
        text = stringResource(
            when (split.mode) {
                SplitTunnelMode.DISABLED -> R.string.split_caption_off
                SplitTunnelMode.EXCLUDE -> R.string.split_caption_exclude
                SplitTunnelMode.INCLUDE -> R.string.split_caption_include
            },
        ),
        style = PmType.Caption,
    )
    if (sessionActive) {
        Spacer(modifier = Modifier.height(PmSpace.s1))
        Text(
            text = stringResource(R.string.split_applies_next_connect),
            style = PmType.Caption.copy(color = PmColor.TextTertiary),
        )
    }

    if (split.mode == SplitTunnelMode.DISABLED) return

    PmOverline(text = stringResource(R.string.split_domains))
    PmListEditor(
        items = split.domains,
        placeholder = stringResource(R.string.split_domain_placeholder),
        emptyText = stringResource(R.string.split_list_empty),
        invalidText = stringResource(R.string.split_domain_invalid),
        duplicateText = stringResource(R.string.split_domain_duplicate),
        normalize = UiFormat::normalizeDomain,
        onAdd = { d -> onSave(current.copy(domains = current.domains + d)) },
        onRemove = { d -> onSave(current.copy(domains = current.domains - d)) },
        keyboardType = KeyboardType.Uri,
    )

    PmOverline(text = stringResource(R.string.split_cidrs))
    PmListEditor(
        items = split.cidrs,
        placeholder = stringResource(R.string.split_cidr_placeholder),
        emptyText = stringResource(R.string.split_list_empty),
        invalidText = stringResource(R.string.split_cidr_invalid),
        duplicateText = stringResource(R.string.split_domain_duplicate),
        normalize = UiFormat::normalizeCidr,
        onAdd = { c -> onSave(current.copy(cidrs = current.cidrs + c)) },
        onRemove = { c -> onSave(current.copy(cidrs = current.cidrs - c)) },
        keyboardType = KeyboardType.Ascii,
    )

    PmOverline(
        text = stringResource(R.string.split_apps),
        trailing = {
            PmGhostButton(
                label = stringResource(R.string.action_refresh),
                enabled = !loadingApps,
                onClick = onRefreshApps,
            )
        },
    )
    AppPicker(
        apps = installedApps,
        loading = loadingApps,
        selected = split.apps,
        onToggle = { pkg, checked ->
            val apps = if (checked) {
                if (pkg in current.apps) current.apps else current.apps + pkg
            } else {
                current.apps - pkg
            }
            onSave(current.copy(apps = apps))
        },
        onRefresh = onRefreshApps,
    )
}

@Composable
private fun AppPicker(
    apps: List<InstalledAppInfo>,
    loading: Boolean,
    selected: List<String>,
    onToggle: (String, Boolean) -> Unit,
    onRefresh: () -> Unit,
) {
    LaunchedEffect(Unit) {
        if (apps.isEmpty() && !loading) onRefresh()
    }
    var query by remember { mutableStateOf("") }
    val selectedSet = remember(selected) { selected.toSet() }
    // Sorted by label only, so rows never jump while the user ticks boxes.
    val filtered = remember(apps, query) {
        val q = query.trim().lowercase(Locale.ROOT)
        apps.asSequence()
            .filter {
                q.isEmpty() ||
                    it.label.lowercase(Locale.ROOT).contains(q) ||
                    it.packageName.lowercase(Locale.ROOT).contains(q)
            }
            .sortedBy { it.label.lowercase(Locale.ROOT) }
            .toList()
    }

    val count = selectedSet.size
    Text(
        text = if (count == 0) {
            stringResource(R.string.split_apps_none_selected)
        } else {
            pluralStringResource(R.plurals.apps_selected, count, count)
        },
        style = PmType.Caption,
    )
    Spacer(modifier = Modifier.height(PmSpace.s3))
    PmTextInput(
        value = query,
        onValueChange = { query = it },
        placeholder = stringResource(R.string.split_apps_search),
        imeAction = ImeAction.Search,
    )
    Spacer(modifier = Modifier.height(PmSpace.s2))

    when {
        loading && apps.isEmpty() -> Text(
            text = stringResource(R.string.split_apps_loading),
            style = PmType.Caption.copy(color = PmColor.TextTertiary),
            modifier = Modifier.padding(vertical = PmSpace.s3),
        )
        filtered.isEmpty() -> Text(
            text = stringResource(R.string.split_apps_empty),
            style = PmType.Caption.copy(color = PmColor.TextTertiary),
            modifier = Modifier.padding(vertical = PmSpace.s3),
        )
        else -> LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 360.dp),
        ) {
            itemsIndexed(filtered, key = { _, app -> app.packageName }) { idx, app ->
                val checked = app.packageName in selectedSet
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = PmSize.TouchTargetMin)
                        .toggleable(
                            value = checked,
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            role = Role.Checkbox,
                            onValueChange = { onToggle(app.packageName, it) },
                        ),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    PmCheckbox(
                        checked = checked,
                        onCheckedChange = { onToggle(app.packageName, it) },
                    )
                    Spacer(modifier = Modifier.width(PmSpace.s2))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = app.label.ifEmpty { app.packageName },
                            style = PmType.Body,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = app.packageName,
                            style = PmType.MonoSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (idx < filtered.lastIndex) {
                    PmHairlineDivider(modifier = Modifier.padding(start = PmSize.TouchTargetMin))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Subscriptions
// ---------------------------------------------------------------------------

@Composable
private fun ColumnScope.SubscriptionsSection(uiState: ClientUiState, actions: SettingsActions) {
    val subs = uiState.subscriptionsState

    // Transient form drafts. Deliberately plain `remember` (not saveable): the
    // URL may carry a token and must never land in the saved-instance Bundle.
    var url by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var autoUpdate by remember { mutableStateOf(true) }
    var intervalHours by remember { mutableStateOf(24) }
    var urlError by remember { mutableStateOf(false) }
    var pendingCount by remember { mutableStateOf<Int?>(null) }

    LaunchedEffect(subs.items.size) {
        val p = pendingCount
        if (p != null && subs.items.size > p) {
            url = ""
            name = ""
            urlError = false
            pendingCount = null
        }
    }

    val submit: () -> Unit = {
        val trimmed = url.trim()
        if (!trimmed.lowercase(Locale.ROOT).startsWith("https://") || trimmed.length <= "https://".length) {
            urlError = true
        } else {
            urlError = false
            pendingCount = subs.items.size
            actions.onAddSubscription(name.trim(), trimmed, autoUpdate, intervalHours)
        }
    }

    PmOverline(text = stringResource(R.string.sub_add_section))
    PmTextInput(
        value = url,
        onValueChange = {
            url = it
            urlError = false
        },
        placeholder = stringResource(R.string.sub_url_placeholder),
        isError = urlError,
        secret = true,
        keyboardType = KeyboardType.Uri,
        imeAction = ImeAction.Next,
    )
    Spacer(modifier = Modifier.height(PmSpace.s2))
    Text(
        text = stringResource(if (urlError) R.string.sub_url_invalid else R.string.sub_url_caption),
        style = PmType.Caption.copy(color = if (urlError) PmColor.StatusDanger else PmColor.TextTertiary),
    )
    Spacer(modifier = Modifier.height(PmSpace.s3))
    PmTextInput(
        value = name,
        onValueChange = { name = it },
        placeholder = stringResource(R.string.sub_name_placeholder),
        imeAction = ImeAction.Done,
        onImeAction = submit,
    )
    PmToggleRow(
        title = stringResource(R.string.sub_auto_update),
        checked = autoUpdate,
        onCheckedChange = { autoUpdate = it },
    )
    if (autoUpdate) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = stringResource(R.string.sub_interval), style = PmType.Caption)
            Spacer(modifier = Modifier.width(PmSpace.s4))
            PmSegmentedTrack(
                options = SUB_INTERVALS_HOURS.map { stringResource(R.string.sub_interval_hours, it) },
                selectedIndex = SUB_INTERVALS_HOURS.indexOf(intervalHours).coerceAtLeast(0),
                onSelect = { idx -> intervalHours = SUB_INTERVALS_HOURS[idx] },
                modifier = Modifier.weight(1f),
            )
        }
    }
    Spacer(modifier = Modifier.height(PmSpace.s3))
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (subs.error.isNotEmpty()) {
            Text(
                text = UiFormat.redactUrls(subs.error),
                style = PmType.Caption.copy(color = PmColor.StatusDanger),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
        } else {
            Spacer(modifier = Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.width(PmSpace.s3))
        PmSmallPrimaryButton(
            label = stringResource(if (subs.adding) R.string.sub_adding else R.string.action_add),
            enabled = url.isNotBlank() && !subs.adding,
            onClick = submit,
        )
    }

    // ---- List ----
    var confirmingId by remember { mutableStateOf<String?>(null) }
    var deleteProfiles by remember { mutableStateOf(false) }
    LaunchedEffect(confirmingId, deleteProfiles) {
        if (confirmingId != null) {
            delay(5_000L)
            confirmingId = null
            deleteProfiles = false
        }
    }

    PmOverline(
        text = stringResource(R.string.sub_list_section),
        trailing = {
            if (subs.items.isNotEmpty()) {
                PmGhostButton(
                    label = stringResource(if (subs.updatingAll) R.string.sub_updating else R.string.sub_update_all),
                    enabled = !subs.updatingAll,
                    onClick = actions.onUpdateAllSubscriptions,
                )
            }
        },
    )
    if (subs.items.isEmpty()) {
        Text(text = stringResource(R.string.sub_empty), style = PmType.Caption)
        return
    }
    subs.items.forEachIndexed { idx, sub ->
        val profileCount = uiState.profiles.count { it.subscriptionId == sub.id }
        SubscriptionRow(
            sub = sub,
            profileCount = profileCount,
            updating = subs.updatingAll || sub.id in subs.updatingIds,
            confirmingDelete = confirmingId == sub.id,
            deleteProfiles = deleteProfiles,
            onDeleteProfilesChange = { deleteProfiles = it },
            onToggleAutoUpdate = { enabled -> actions.onToggleSubscriptionAutoUpdate(sub.id, enabled) },
            onUpdateNow = { actions.onUpdateSubscription(sub.id) },
            onRequestDelete = {
                deleteProfiles = false
                confirmingId = sub.id
            },
            onCancelDelete = {
                confirmingId = null
                deleteProfiles = false
            },
            onConfirmDelete = {
                val alsoProfiles = deleteProfiles
                confirmingId = null
                deleteProfiles = false
                actions.onRemoveSubscription(sub.id, alsoProfiles)
            },
        )
        if (idx < subs.items.lastIndex) PmHairlineDivider()
    }
}

@Composable
private fun SubscriptionRow(
    sub: SubscriptionUi,
    profileCount: Int,
    updating: Boolean,
    confirmingDelete: Boolean,
    deleteProfiles: Boolean,
    onDeleteProfilesChange: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onUpdateNow: () -> Unit,
    onRequestDelete: () -> Unit,
    onCancelDelete: () -> Unit,
    onConfirmDelete: () -> Unit,
) {
    // Names only: the subscription URL may embed a token and is never rendered.
    val displayName = sub.name.ifEmpty { "—" }
    val hasError = sub.lastError.isNotEmpty()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = PmSpace.s4),
    ) {
        if (confirmingDelete) {
            Text(
                text = stringResource(R.string.sub_delete_confirm, displayName),
                style = PmType.Body,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (profileCount > 0) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PmCheckbox(checked = deleteProfiles, onCheckedChange = onDeleteProfilesChange)
                    Text(
                        text = pluralStringResource(R.plurals.sub_delete_profiles_count, profileCount, profileCount),
                        style = PmType.Caption.copy(color = PmColor.TextPrimary),
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                PmGhostButton(label = stringResource(R.string.action_cancel), onClick = onCancelDelete)
                Spacer(modifier = Modifier.width(PmSpace.s2))
                PmDestructiveButton(label = stringResource(R.string.action_delete), onClick = onConfirmDelete)
            }
        } else {
            SubscriptionDetails(
                sub = sub,
                displayName = displayName,
                hasError = hasError,
                profileCount = profileCount,
                updating = updating,
                onToggleAutoUpdate = onToggleAutoUpdate,
                onUpdateNow = onUpdateNow,
                onRequestDelete = onRequestDelete,
            )
        }
    }
}

@Composable
private fun SubscriptionDetails(
    sub: SubscriptionUi,
    displayName: String,
    hasError: Boolean,
    profileCount: Int,
    updating: Boolean,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onUpdateNow: () -> Unit,
    onRequestDelete: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmStatusDot(
                kind = when {
                    hasError -> DotKind.DANGER
                    sub.lastUpdated.isEmpty() -> DotKind.UNKNOWN
                    else -> DotKind.OK
                },
                size = 6.dp,
            )
            Spacer(modifier = Modifier.width(PmSpace.s3))
            Text(
                text = displayName,
                style = PmType.Body,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (hasError) {
                Spacer(modifier = Modifier.width(PmSpace.s3))
                PmStatusWord(kind = DotKind.DANGER, text = stringResource(R.string.sub_error_badge))
            }
        }

        val indent = Modifier.padding(start = 14.dp)
        Spacer(modifier = Modifier.height(PmSpace.s1))
        val updatedText = if (sub.lastUpdated.isEmpty()) {
            stringResource(R.string.sub_never_updated)
        } else {
            stringResource(R.string.sub_updated, UiFormat.shortTimestamp(sub.lastUpdated))
        }
        val scheduleText = if (sub.autoUpdate) {
            stringResource(R.string.sub_every_hours, sub.intervalHours)
        } else {
            stringResource(R.string.sub_manual)
        }
        Text(
            text = "${profilesLabel(profileCount)} · $updatedText · $scheduleText",
            style = PmType.MonoSmall,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = indent,
        )

        val hasUsage = sub.uploadBytes > 0L || sub.downloadBytes > 0L || sub.totalBytes > 0L || sub.expireUnix > 0L
        if (hasUsage) {
            val fraction = sub.usageFraction
            if (fraction != null) {
                Spacer(modifier = Modifier.height(PmSpace.s3))
                PmProgressBar(
                    progress = fraction,
                    fillColor = when {
                        fraction >= 1f -> PmColor.StatusDanger
                        fraction >= 0.9f -> PmColor.StatusWarning
                        else -> PmColor.AccentBase
                    },
                    modifier = indent,
                )
            }
            Spacer(modifier = Modifier.height(PmSpace.s2))
            Text(
                text = stringResource(R.string.sub_upload, Formatters.formatBytesInline(sub.uploadBytes)) +
                    " · " +
                    stringResource(R.string.sub_download, Formatters.formatBytesInline(sub.downloadBytes)),
                style = PmType.MonoSmall.copy(color = PmColor.TextSecondary),
                modifier = indent,
            )
            val totalText = if (sub.totalBytes > 0L) {
                stringResource(R.string.sub_total, Formatters.formatBytesInline(sub.totalBytes))
            } else {
                stringResource(R.string.sub_unlimited)
            }
            val expired = sub.expireUnix > 0L && sub.expireUnix * 1000L < System.currentTimeMillis()
            val expireText = when {
                sub.expireUnix <= 0L -> null
                expired -> stringResource(R.string.sub_expired, UiFormat.unixDate(sub.expireUnix))
                else -> stringResource(R.string.sub_expires, UiFormat.unixDate(sub.expireUnix))
            }
            Row(modifier = indent) {
                Text(
                    text = totalText,
                    style = PmType.MonoSmall.copy(color = PmColor.TextSecondary),
                )
                if (expireText != null) {
                    Text(
                        text = " · $expireText",
                        style = PmType.MonoSmall.copy(
                            color = if (expired) PmColor.StatusWarning else PmColor.TextSecondary,
                        ),
                    )
                }
            }
        }

        if (hasError) {
            Spacer(modifier = Modifier.height(PmSpace.s2))
            Text(
                text = UiFormat.redactUrls(Formatters.sanitizeText(sub.lastError)),
                style = PmType.Caption.copy(color = PmColor.StatusDanger),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = indent,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PmToggle(checked = sub.autoUpdate, onCheckedChange = onToggleAutoUpdate)
            Text(
                text = stringResource(R.string.sub_auto_update),
                style = PmType.LabelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            PmGhostButton(
                label = stringResource(if (updating) R.string.sub_updating else R.string.sub_update_now),
                enabled = !updating,
                onClick = onUpdateNow,
            )
            Spacer(modifier = Modifier.width(PmSpace.s2))
            PmDestructiveButton(
                label = stringResource(R.string.action_delete),
                onClick = onRequestDelete,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------

@Composable
private fun ColumnScope.UpdatesSection(
    settings: SettingsUi,
    update: UpdateUiState,
    actions: SettingsActions,
) {
    PmOverline(text = stringResource(R.string.update_version_section))
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = PmSize.ProfileRowHeight),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = stringResource(R.string.update_current),
            style = PmType.Body,
            modifier = Modifier.weight(1f),
        )
        PmMonoBadge(text = "v" + update.currentVersion.removePrefix("v"))
    }
    PmHairlineDivider()
    PmToggleRow(
        title = stringResource(R.string.update_auto_check),
        caption = stringResource(R.string.update_auto_check_caption),
        checked = settings.autoUpdateCheck,
        onCheckedChange = actions.onSetAutoUpdateCheck,
    )
    Spacer(modifier = Modifier.height(PmSpace.s3))
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        PmOutlineButton(
            label = stringResource(if (update.checking) R.string.update_checking else R.string.update_check),
            enabled = !update.checking && !update.downloading,
            onClick = actions.onCheckForUpdate,
        )
        Spacer(modifier = Modifier.width(PmSpace.s4))
        val release = update.release
        when {
            update.checking -> Unit
            update.error.isNotEmpty() && (release == null || !update.hasAvailableUpdate) -> Text(
                text = UiFormat.redactUrls(Formatters.sanitizeText(update.error)),
                style = PmType.Caption.copy(color = PmColor.StatusDanger),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            update.checkedOnce && !update.hasAvailableUpdate -> PmStatusWord(
                kind = DotKind.OK,
                text = stringResource(R.string.update_up_to_date),
                modifier = Modifier.weight(1f),
            )
            else -> Unit
        }
    }

    val release = update.release
    if (release != null && update.hasAvailableUpdate) {
        Spacer(modifier = Modifier.height(PmSpace.s5))
        ReleaseCard(
            release = release,
            update = update,
            skipped = settings.skippedVersion.isNotEmpty() && settings.skippedVersion == release.version,
            actions = actions,
        )
    }
}

@Composable
private fun ReleaseCard(
    release: ReleaseInfoUi,
    update: UpdateUiState,
    skipped: Boolean,
    actions: SettingsActions,
) {
    val shape = RoundedCornerShape(PmRadius.Md)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(PmColor.BgBase)
            .border(1.dp, PmColor.LineDefault, shape)
            .padding(PmSpace.s5),
    ) {
        Text(
            text = stringResource(R.string.update_available_title, release.version.removePrefix("v")),
            style = PmType.Heading,
        )
        val publishedText = if (release.publishedAt.isNotEmpty()) {
            stringResource(R.string.update_published, UiFormat.shortTimestamp(release.publishedAt))
        } else {
            null
        }
        val assetText = if (release.assetSize > 0L) {
            stringResource(R.string.update_asset, Formatters.formatBytesInline(release.assetSize))
        } else {
            null
        }
        val meta = listOfNotNull(publishedText, assetText)
        if (meta.isNotEmpty()) {
            Spacer(modifier = Modifier.height(PmSpace.s1))
            Text(text = meta.joinToString(" · "), style = PmType.MonoSmall)
        }

        Text(
            text = stringResource(R.string.update_notes),
            style = PmType.Overline,
            modifier = Modifier.padding(top = PmSpace.s5, bottom = PmSpace.s3),
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 240.dp)
                .verticalScroll(rememberScrollState()),
        ) {
            Text(
                text = release.releaseNotes.trim().ifEmpty { stringResource(R.string.update_no_notes) },
                style = PmType.Caption,
            )
        }

        if (update.downloading) {
            Spacer(modifier = Modifier.height(PmSpace.s4))
            PmProgressBar(progress = update.downloadProgress)
            Spacer(modifier = Modifier.height(PmSpace.s2))
            Row(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = stringResource(R.string.update_downloading),
                    style = PmType.Caption,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = "${(update.downloadProgress.coerceIn(0f, 1f) * 100f).toInt()}%",
                    style = PmType.MonoSmall.copy(color = PmColor.TextSecondary),
                )
            }
        }
        if (update.error.isNotEmpty()) {
            Spacer(modifier = Modifier.height(PmSpace.s3))
            Text(
                text = UiFormat.redactUrls(Formatters.sanitizeText(update.error)),
                style = PmType.Caption.copy(color = PmColor.StatusDanger),
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
        }
        val apkReady = !update.downloadedApkPath.isNullOrEmpty()
        val hasApkAsset = release.assetUrl.isNotBlank() &&
            (release.assetName.isBlank() || release.assetName.lowercase().endsWith(".apk"))
        if (apkReady) {
            Spacer(modifier = Modifier.height(PmSpace.s3))
            PmStatusWord(kind = DotKind.OK, text = stringResource(R.string.update_verified))
        } else if (!hasApkAsset) {
            Spacer(modifier = Modifier.height(PmSpace.s3))
            Text(
                text = stringResource(R.string.update_no_apk),
                style = PmType.Caption.copy(color = PmColor.TextTertiary),
            )
        }

        Spacer(modifier = Modifier.height(PmSpace.s4))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            if (apkReady) {
                PmSmallPrimaryButton(
                    label = stringResource(R.string.update_install),
                    onClick = actions.onInstallDownloadedApk,
                )
            } else if (hasApkAsset) {
                PmSmallPrimaryButton(
                    label = stringResource(
                        if (update.downloading) R.string.update_downloading else R.string.update_download_install,
                    ),
                    enabled = !update.downloading,
                    onClick = actions.onDownloadUpdate,
                )
            }
        }
        if (skipped) {
            Text(
                text = stringResource(R.string.update_skipped),
                style = PmType.Caption.copy(color = PmColor.TextTertiary),
                modifier = Modifier.padding(top = PmSpace.s2),
            )
        } else if (!update.downloading && !apkReady) {
            PmGhostButton(
                label = stringResource(R.string.update_skip),
                onClick = { actions.onSkipUpdateVersion(release.version) },
            )
        }
    }
}
