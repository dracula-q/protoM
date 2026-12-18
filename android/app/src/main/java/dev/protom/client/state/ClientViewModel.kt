package dev.protom.client.state

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.Arrays

/**
 * Unidirectional UI state store for protoM Android.
 *
 * Security invariants:
 *  - Raw imported links/JSON bytes are held ONLY inside private `importBuffer`,
 *    NEVER placed into ClientUiState or any Compose Text widget, and zeroed
 *    immediately on import completion or Clear.
 *  - Stale lifecycle events from older session IDs are dropped.
 *  - Clipboard is cleared via `onClearClipboard` after a clipboard import.
 */
/**
 * Localizable toast copy provider so Android uses R.string.* with a
 * locale-wrapped Context while JVM unit tests work with zero Android dependencies.
 */
interface ToastStrings {
    fun alreadyStarting(): String = "Already starting"
    fun imported(name: String): String = "Imported \"$name\""
    fun importedClipboardCleared(name: String): String = "Imported \"$name\" · clipboard cleared"
    fun renameFailed(): String = "Rename failed"
    fun disconnectToDelete(): String = "Disconnect to delete"
    fun profileDeleted(): String = "Profile deleted"
    fun deleteFailed(): String = "Delete failed"
    fun storageActive(): String = "Secure storage active"
    fun storageStillUnavailable(): String = "Secure storage still unavailable"
    fun subscriptionAdded(): String = "Subscription added"
    fun subscriptionUpdated(): String = "Subscription updated"
    fun subscriptionRemoved(): String = "Subscription deleted"
    fun subscriptionUpdateFailed(): String = "Subscription update failed"
    fun killSwitchDisengaged(): String = "Kill Switch disengaged · traffic unblocked"
    fun settingsSaved(): String = "Settings saved"
    fun splitTunnelSaved(): String = "Split tunneling saved · applies on next connect"
    fun upToDate(): String = "You have the latest version"
    fun updateDownloaded(): String = "Update downloaded and verified"
    fun updateCheckFailed(reason: String): String = "Could not check for updates · $reason"
    fun updateDownloadFailed(reason: String): String = "Download failed · $reason"
    fun logsCopied(): String = "Logs copied"
    fun logsCleared(): String = "Logs cleared"
    fun bundleExportFailed(): String = "Could not export diagnostic bundle"

    companion object {
        val Default: ToastStrings = object : ToastStrings {}
    }
}

class ClientStateController(
    private val gateway: ControllerGateway,
    private val scope: CoroutineScope,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val onStartVpnRequested: (profileId: String) -> Unit = {},
    private val onStopVpnRequested: () -> Unit = {},
    private val onClearClipboard: () -> Unit = {},
    private val onLanguageChanged: (language: String) -> Unit = {},
    private val onLoadInstalledApps: suspend () -> List<InstalledAppInfo> = { emptyList() },
    private val onDisengageKillSwitchVpn: () -> Unit = {},
    private val onOpenSystemVpnSettings: () -> Unit = {},
    private val onInstallApk: (apkPath: String) -> Unit = {},
    private val updateDownloadDirProvider: () -> String = { "" },
    private val onSyncBootPreferences: (SettingsUi) -> Unit = {},
    private val isVpnPermissionGranted: () -> Boolean = { false },
    private val onCopyLogsText: (String) -> Unit = {},
    private val onShareDiagnosticBundle: (String) -> Unit = {},
    private val toastStrings: ToastStrings = ToastStrings.Default,
    abiLabel: String = "arm64-v8a",
) {
    private val initialVersion = gateway.version()

    private val _state = MutableStateFlow(
        ClientUiState(
            versionLabel = "v$initialVersion",
            abiLabel = abiLabel,
            updateState = UpdateUiState(currentVersion = initialVersion),
        )
    )
    val state: StateFlow<ClientUiState> = _state.asStateFlow()

    // Private write-only secret buffer; NEVER exposed in ClientUiState.
    private var importBuffer: ByteArray? = null
    private var importGeneration: Long = 0L
    private var lastObservedSessionId: Long = 0L
    private var toastJob: Job? = null
    private var diagnoseJob: Job? = null
    private var autoConnectAttempted: Boolean = false
    private var autoUpdateChecked: Boolean = false
    @Volatile
    private var serviceKillSwitchActive: Boolean = false

    fun refreshAll() {
        scope.launch {
            val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(emptyList()) }
            val snap = withContext(ioDispatcher) { runCatching { gateway.snapshot() }.getOrDefault(SnapshotUi()) }
            val settings = withContext(ioDispatcher) { runCatching { gateway.getSettings() }.getOrDefault(SettingsUi()) }
            val subs = withContext(ioDispatcher) { runCatching { gateway.listSubscriptions() }.getOrDefault(emptyList()) }
            val traffic = withContext(ioDispatcher) { runCatching { gateway.getTrafficHistory() }.getOrDefault(emptyList()) }
            val curState = _state.value
            val logs = if (curState.activeSheet == ActiveSheet.DIAGNOSTICS && curState.activeDiagnosticsTab == DiagnosticsTab.LOGS) {
                withContext(ioDispatcher) {
                    runCatching { gateway.getLogs(curState.logLevelFilter, curState.logQuery) }.getOrDefault(curState.logs)
                }
            } else {
                curState.logs
            }

            if (snap.sessionId > lastObservedSessionId) {
                lastObservedSessionId = snap.sessionId
            }

            var resolvedActiveId: String? = null
            var resolvedKsActive = false
            _state.update { cur ->
                val activeId = when {
                    cur.activeProfileId != null && profiles.any { it.id == cur.activeProfileId } -> cur.activeProfileId
                    settings.selectedProfileId.isNotEmpty() && profiles.any { it.id == settings.selectedProfileId } -> settings.selectedProfileId
                    snap.profileId.isNotEmpty() && profiles.any { it.id == snap.profileId } -> snap.profileId
                    else -> profiles.firstOrNull()?.id
                }
                resolvedActiveId = activeId
                val ksActive = snap.killSwitchActive || serviceKillSwitchActive
                resolvedKsActive = ksActive
                val effectiveSnap = if (ksActive != snap.killSwitchActive) {
                    snap.copy(killSwitchActive = ksActive)
                } else {
                    snap
                }
                val effectiveSettings = settings.copy(selectedProfileId = activeId ?: "")
                cur.copy(
                    profiles = profiles,
                    activeProfileId = activeId,
                    snapshot = effectiveSnap,
                    trafficHistory = traffic,
                    logs = logs,
                    settings = effectiveSettings,
                    killSwitchActive = ksActive,
                    subscriptionsState = cur.subscriptionsState.copy(items = subs),
                    banner = computeBanner(effectiveSnap, cur.banner),
                )
            }

            onSyncBootPreferences(_state.value.settings)

            // Auto-connect once on launch if enabled and VPN permission is already granted.
            if (!autoConnectAttempted) {
                autoConnectAttempted = true
                val targetId = resolvedActiveId
                if (settings.autoConnect &&
                    !targetId.isNullOrBlank() &&
                    snap.state == SessionState.IDLE &&
                    !resolvedKsActive &&
                    isVpnPermissionGranted()
                ) {
                    onStartVpnRequested(targetId)
                }
            }

            // Optional background update check once per launch when enabled.
            if (!autoUpdateChecked && settings.autoUpdateCheck) {
                autoUpdateChecked = true
                checkForUpdate(silent = true)
            }
        }
    }

    fun refreshSnapshot() {
        scope.launch {
            val snap = withContext(ioDispatcher) { runCatching { gateway.snapshot() }.getOrNull() } ?: return@launch
            if (snap.sessionId < lastObservedSessionId) return@launch
            if (snap.sessionId > lastObservedSessionId) {
                lastObservedSessionId = snap.sessionId
            }
            val traffic = withContext(ioDispatcher) {
                runCatching { gateway.getTrafficHistory() }.getOrNull()
            }
            val curState = _state.value
            val refreshedLogs = if (curState.activeSheet == ActiveSheet.DIAGNOSTICS && curState.activeDiagnosticsTab == DiagnosticsTab.LOGS) {
                withContext(ioDispatcher) {
                    runCatching { gateway.getLogs(curState.logLevelFilter, curState.logQuery) }.getOrNull()
                }
            } else {
                null
            }
            _state.update { cur ->
                val ksActive = snap.killSwitchActive || serviceKillSwitchActive
                val effectiveSnap = if (ksActive != snap.killSwitchActive) {
                    snap.copy(killSwitchActive = ksActive)
                } else {
                    snap
                }
                cur.copy(
                    snapshot = effectiveSnap,
                    trafficHistory = traffic ?: cur.trafficHistory,
                    logs = refreshedLogs ?: cur.logs,
                    killSwitchActive = ksActive,
                    banner = computeBanner(effectiveSnap, cur.banner),
                    activeProfileNeedsReconnect = if (snap.state == SessionState.IDLE) false else cur.activeProfileNeedsReconnect,
                )
            }
        }
    }

    fun onKillSwitchStateChanged(active: Boolean) {
        serviceKillSwitchActive = active
        _state.update { cur ->
            val updatedSnap = cur.snapshot.copy(killSwitchActive = active)
            cur.copy(
                killSwitchActive = active,
                snapshot = updatedSnap,
                banner = computeBanner(updatedSnap, cur.banner),
            )
        }
    }

    fun onLifecycleEvent(event: LifecycleEventUi) {
        if (event.version != 1) return
        if (event.session < lastObservedSessionId) {
            // Drop late events from older session IDs.
            return
        }
        lastObservedSessionId = event.session
        val (errMsg, errCode) = if (event.error.isNotEmpty()) {
            Formatters.classifyError(event.error)
        } else {
            "" to ""
        }
        _state.update { cur ->
            val nextKs = when {
                event.killSwitchActive -> true
                event.state == SessionState.RUNNING || event.state == SessionState.IDLE -> {
                    serviceKillSwitchActive = false
                    false
                }
                event.state == SessionState.FAILED -> serviceKillSwitchActive
                else -> cur.killSwitchActive
            }
            val updatedSnap = cur.snapshot.copy(
                sessionId = event.session,
                state = event.state,
                serverState = event.server,
                lastError = errMsg,
                lastErrorCode = errCode,
                killSwitchActive = nextKs,
            )
            cur.copy(
                snapshot = updatedSnap,
                killSwitchActive = nextKs,
                banner = computeBanner(updatedSnap, cur.banner),
                activeProfileNeedsReconnect = if (event.state == SessionState.IDLE) false else cur.activeProfileNeedsReconnect,
            )
        }
        refreshSnapshot()
    }

    fun onVpnPermissionDenied() {
        _state.update { cur ->
            cur.copy(
                snapshot = cur.snapshot.copy(
                    state = SessionState.FAILED,
                    lastError = "VPN permission denied",
                    lastErrorCode = "VPN_DENIED",
                )
            )
        }
    }

    fun onStartFailure(rawError: String) {
        val (msg, code) = Formatters.classifyError(rawError)
        if (code == "BUSY") {
            showToast(toastStrings.alreadyStarting())
            return
        }
        _state.update { cur ->
            cur.copy(
                snapshot = cur.snapshot.copy(
                    state = SessionState.FAILED,
                    lastError = msg,
                    lastErrorCode = code,
                )
            )
        }
    }

    fun onConnectKeyPressed() {
        val cur = _state.value
        val active = cur.activeProfile
        if (active == null) {
            openSheet(ActiveSheet.PROFILES)
            return
        }
        when (cur.snapshot.state) {
            SessionState.IDLE, SessionState.FAILED -> onStartVpnRequested(active.id)
            SessionState.STARTING, SessionState.RUNNING -> onStopVpnRequested()
            SessionState.STOPPING -> Unit
        }
    }

    fun openSheet(sheet: ActiveSheet) {
        _state.update { it.copy(activeSheet = sheet) }
        when (sheet) {
            ActiveSheet.PROFILES, ActiveSheet.SETTINGS -> refreshAll()
            ActiveSheet.DIAGNOSTICS -> {
                if (_state.value.activeDiagnosticsTab == DiagnosticsTab.LOGS) {
                    refreshLogs()
                }
            }
            else -> Unit
        }
        if (sheet == ActiveSheet.SETTINGS && _state.value.installedApps.isEmpty()) {
            refreshInstalledApps()
        }
    }

    fun openSettings(tab: SettingsTab = SettingsTab.GENERAL) {
        _state.update {
            it.copy(
                activeSheet = ActiveSheet.SETTINGS,
                activeSettingsTab = tab,
            )
        }
        refreshAll()
        if (tab == SettingsTab.NETWORK && _state.value.installedApps.isEmpty()) {
            refreshInstalledApps()
        }
    }

    fun selectSettingsTab(tab: SettingsTab) {
        _state.update { it.copy(activeSettingsTab = tab) }
        if (tab == SettingsTab.NETWORK && _state.value.installedApps.isEmpty()) {
            refreshInstalledApps()
        }
    }

    fun closeSheet() {
        _state.update { it.copy(activeSheet = ActiveSheet.NONE) }
    }

    fun selectActiveProfile(profileId: String) {
        _state.update { cur ->
            val changed = cur.activeProfileId != profileId
            val needsReconnect = changed && cur.isSessionActive && cur.snapshot.profileId != profileId
            cur.copy(
                activeProfileId = profileId,
                activeProfileNeedsReconnect = needsReconnect,
                settings = cur.settings.copy(selectedProfileId = profileId),
                diagnosticsState = if (changed) DiagnosticsUiState() else cur.diagnosticsState,
            )
        }
        onSyncBootPreferences(_state.value.settings)
        scope.launch {
            withContext(ioDispatcher) {
                runCatching { gateway.setSelectedProfile(profileId) }
            }
        }
    }

    // --- Settings, Split Tunneling & Kill Switch ---

    fun setLanguage(language: String) {
        val normalized = BootPreferences.normalizeLanguageCode(language)
        val previous = _state.value.settings.language
        _state.update { cur ->
            cur.copy(settings = cur.settings.copy(language = normalized))
        }
        onSyncBootPreferences(_state.value.settings)
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching {
                    val patch = JSONObject().put("language", normalized).toString()
                    gateway.updateSettingsPatch(patch)
                }
            }
            if (res.isSuccess) {
                if (normalized != previous) {
                    onLanguageChanged(normalized)
                }
            } else {
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Failed to save language" })
            }
        }
    }

    fun setStartOnBoot(enabled: Boolean) {
        _state.update { cur ->
            cur.copy(settings = cur.settings.copy(startOnBoot = enabled))
        }
        onSyncBootPreferences(_state.value.settings)
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching {
                    val patch = JSONObject().put("autostart", enabled).toString()
                    gateway.updateSettingsPatch(patch)
                }
            }
            if (res.isFailure) {
                _state.update { cur -> cur.copy(settings = cur.settings.copy(startOnBoot = !enabled)) }
                onSyncBootPreferences(_state.value.settings)
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Failed to update setting" })
            }
        }
    }

    fun setAutoConnect(enabled: Boolean) {
        _state.update { cur ->
            cur.copy(settings = cur.settings.copy(autoConnect = enabled))
        }
        onSyncBootPreferences(_state.value.settings)
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching {
                    val patch = JSONObject().put("auto_connect", enabled).toString()
                    gateway.updateSettingsPatch(patch)
                }
            }
            if (res.isFailure) {
                _state.update { cur -> cur.copy(settings = cur.settings.copy(autoConnect = !enabled)) }
                onSyncBootPreferences(_state.value.settings)
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Failed to update setting" })
            }
        }
    }

    fun setKillSwitch(enabled: Boolean) {
        if (!enabled) {
            serviceKillSwitchActive = false
        }
        _state.update { cur ->
            cur.copy(
                settings = cur.settings.copy(killSwitch = enabled),
                killSwitchActive = if (!enabled) false else cur.killSwitchActive,
                snapshot = if (!enabled) cur.snapshot.copy(killSwitchActive = false) else cur.snapshot,
            )
        }
        if (!enabled) {
            onDisengageKillSwitchVpn()
        }
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.setKillSwitch(enabled) }
            }
            if (res.isFailure) {
                _state.update { cur -> cur.copy(settings = cur.settings.copy(killSwitch = !enabled)) }
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Failed to update Kill Switch" })
            }
        }
    }

    fun disengageKillSwitch() {
        serviceKillSwitchActive = false
        onDisengageKillSwitchVpn()
        _state.update { cur ->
            cur.copy(
                killSwitchActive = false,
                snapshot = cur.snapshot.copy(killSwitchActive = false),
            )
        }
        scope.launch {
            withContext(ioDispatcher) {
                runCatching { gateway.disengageKillSwitch() }
            }
            refreshSnapshot()
            showToast(toastStrings.killSwitchDisengaged())
        }
    }

    fun openSystemVpnSettings() {
        onOpenSystemVpnSettings()
    }

    fun saveSplitTunnel(splitTunnel: SplitTunnelUi) {
        val cleaned = splitTunnel.copy(
            domains = splitTunnel.domains.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
            cidrs = splitTunnel.cidrs.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
            apps = splitTunnel.apps.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
        )
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.setSplitTunnel(cleaned) }
            }
            if (res.isSuccess) {
                _state.update { cur ->
                    cur.copy(settings = cur.settings.copy(splitTunnel = cleaned))
                }
                showToast(toastStrings.splitTunnelSaved())
            } else {
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Invalid split tunnel rules" })
            }
        }
    }

    fun refreshInstalledApps() {
        if (_state.value.loadingInstalledApps) return
        _state.update { it.copy(loadingInstalledApps = true) }
        scope.launch {
            val apps = withContext(ioDispatcher) {
                runCatching { onLoadInstalledApps() }.getOrDefault(emptyList())
            }
            _state.update { cur ->
                cur.copy(
                    installedApps = apps,
                    loadingInstalledApps = false,
                )
            }
        }
    }

    // --- Subscriptions ---

    fun addSubscription(name: String, url: String, autoUpdate: Boolean, intervalHours: Int) {
        val cleanUrl = url.trim()
        if (cleanUrl.isEmpty()) return
        _state.update { cur ->
            cur.copy(subscriptionsState = cur.subscriptionsState.copy(adding = true, error = ""))
        }
        scope.launch {
            val op = withContext(ioDispatcher) {
                runCatching { gateway.addSubscription(name.trim(), cleanUrl, autoUpdate, intervalHours) }
                    .getOrElse { SubscriptionOpResult(ok = false, error = Formatters.sanitizeText(it.message)) }
            }
            val subs = withContext(ioDispatcher) { runCatching { gateway.listSubscriptions() }.getOrDefault(_state.value.subscriptionsState.items) }
            val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(_state.value.profiles) }
            _state.update { cur ->
                cur.copy(
                    profiles = profiles,
                    activeProfileId = cur.activeProfileId ?: profiles.firstOrNull()?.id,
                    subscriptionsState = cur.subscriptionsState.copy(
                        items = subs,
                        adding = false,
                        error = if (op.ok) "" else op.error,
                    ),
                )
            }
            if (op.ok) {
                showToast(toastStrings.subscriptionAdded())
            } else {
                showToast(op.error.ifEmpty { toastStrings.subscriptionUpdateFailed() })
            }
        }
    }

    fun updateSubscription(id: String) {
        if (id in _state.value.subscriptionsState.updatingIds) return
        _state.update { cur ->
            cur.copy(
                subscriptionsState = cur.subscriptionsState.copy(
                    updatingIds = cur.subscriptionsState.updatingIds + id,
                    error = "",
                )
            )
        }
        scope.launch {
            val op = withContext(ioDispatcher) {
                runCatching { gateway.updateSubscription(id) }
                    .getOrElse { SubscriptionOpResult(ok = false, error = Formatters.sanitizeText(it.message)) }
            }
            val subs = withContext(ioDispatcher) { runCatching { gateway.listSubscriptions() }.getOrDefault(_state.value.subscriptionsState.items) }
            val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(_state.value.profiles) }
            _state.update { cur ->
                cur.copy(
                    profiles = profiles,
                    subscriptionsState = cur.subscriptionsState.copy(
                        items = subs,
                        updatingIds = cur.subscriptionsState.updatingIds - id,
                        error = if (op.ok) "" else op.error,
                    ),
                )
            }
            if (op.ok) {
                showToast(toastStrings.subscriptionUpdated())
            } else {
                showToast(op.error.ifEmpty { toastStrings.subscriptionUpdateFailed() })
            }
        }
    }

    fun updateAllSubscriptions() {
        if (_state.value.subscriptionsState.updatingAll) return
        _state.update { cur ->
            cur.copy(subscriptionsState = cur.subscriptionsState.copy(updatingAll = true, error = ""))
        }
        scope.launch {
            val op = withContext(ioDispatcher) {
                runCatching { gateway.updateAllSubscriptions() }
                    .getOrElse { SubscriptionOpResult(ok = false, error = Formatters.sanitizeText(it.message)) }
            }
            val subs = withContext(ioDispatcher) { runCatching { gateway.listSubscriptions() }.getOrDefault(_state.value.subscriptionsState.items) }
            val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(_state.value.profiles) }
            _state.update { cur ->
                cur.copy(
                    profiles = profiles,
                    subscriptionsState = cur.subscriptionsState.copy(
                        items = subs,
                        updatingAll = false,
                        error = if (op.ok) "" else op.error,
                    ),
                )
            }
            if (op.ok) {
                showToast(toastStrings.subscriptionUpdated())
            } else {
                showToast(op.error.ifEmpty { toastStrings.subscriptionUpdateFailed() })
            }
        }
    }

    fun toggleSubscriptionAutoUpdate(id: String, enabled: Boolean) {
        _state.update { cur ->
            cur.copy(
                subscriptionsState = cur.subscriptionsState.copy(
                    items = cur.subscriptionsState.items.map {
                        if (it.id == id) it.copy(autoUpdate = enabled) else it
                    }
                )
            )
        }
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.setSubscriptionAutoUpdate(id, enabled) }
            }
            if (res.isFailure) {
                refreshAll()
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Failed to update subscription" })
            }
        }
    }

    fun removeSubscription(id: String, deleteProfiles: Boolean) {
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.removeSubscription(id, deleteProfiles) }
            }
            if (res.isSuccess) {
                refreshAll()
                showToast(toastStrings.subscriptionRemoved())
            } else {
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { toastStrings.deleteFailed() })
            }
        }
    }

    // --- Auto-Updater ---

    fun setAutoUpdateCheck(enabled: Boolean) {
        _state.update { cur ->
            cur.copy(settings = cur.settings.copy(autoUpdateCheck = enabled))
        }
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching {
                    val patch = JSONObject().put("auto_update_check", enabled).toString()
                    gateway.updateSettingsPatch(patch)
                }
            }
            if (res.isFailure) {
                _state.update { cur -> cur.copy(settings = cur.settings.copy(autoUpdateCheck = !enabled)) }
            }
        }
    }

    fun checkForUpdate(silent: Boolean = false) {
        if (_state.value.updateState.checking) return
        val currentVersion = _state.value.updateState.currentVersion
        _state.update { cur ->
            cur.copy(updateState = cur.updateState.copy(checking = true, error = ""))
        }
        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.checkForUpdate(currentVersion) }
                    .getOrElse { UpdateCheckCallResult(ok = false, error = Formatters.sanitizeText(it.message)) }
            }
            _state.update { cur ->
                cur.copy(
                    updateState = cur.updateState.copy(
                        checking = false,
                        checkedOnce = true,
                        release = if (res.ok) res.release else cur.updateState.release,
                        error = if (res.ok) "" else res.error,
                    )
                )
            }
            if (!silent) {
                when {
                    !res.ok -> showToast(toastStrings.updateCheckFailed(res.error.ifEmpty { "error" }))
                    res.release?.updateAvailable == true -> showToast("v${res.release.version.removePrefix("v")}")
                    else -> showToast(toastStrings.upToDate())
                }
            }
        }
    }

    fun downloadUpdate() {
        val curUpdate = _state.value.updateState
        if (curUpdate.downloading) return
        val rel = curUpdate.release ?: return
        if (!rel.updateAvailable || rel.rawJson.isEmpty()) return
        val destDir = updateDownloadDirProvider()
        if (destDir.isEmpty()) {
            showToast("Download directory unavailable")
            return
        }

        _state.update { cur ->
            cur.copy(
                updateState = cur.updateState.copy(
                    downloading = true,
                    downloadProgress = 0f,
                    downloadedApkPath = null,
                    error = "",
                )
            )
        }

        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.downloadUpdate(rel.rawJson, destDir) }
                    .getOrElse { UpdateDownloadCallResult(ok = false, error = Formatters.sanitizeText(it.message)) }
            }
            _state.update { cur ->
                cur.copy(
                    updateState = cur.updateState.copy(
                        downloading = false,
                        downloadProgress = if (res.ok) 1f else 0f,
                        downloadedApkPath = if (res.ok) res.path else null,
                        error = if (res.ok) "" else res.error,
                    )
                )
            }
            if (res.ok && res.path.isNotEmpty()) {
                showToast(toastStrings.updateDownloaded())
                onInstallApk(res.path)
            } else {
                showToast(toastStrings.updateDownloadFailed(res.error.ifEmpty { "error" }))
            }
        }
    }

    fun installDownloadedApk() {
        val path = _state.value.updateState.downloadedApkPath ?: return
        onInstallApk(path)
    }

    fun skipUpdateVersion(version: String) {
        val trimmed = version.trim()
        _state.update { cur ->
            cur.copy(settings = cur.settings.copy(skippedVersion = trimmed))
        }
        scope.launch {
            withContext(ioDispatcher) {
                runCatching {
                    val patch = JSONObject().put("skipped_version", trimmed).toString()
                    gateway.updateSettingsPatch(patch)
                }
            }
        }
    }

    fun buildSettingsActions(): SettingsActions = SettingsActions(
        onSelectTab = ::selectSettingsTab,
        onSetLanguage = ::setLanguage,
        onSetStartOnBoot = ::setStartOnBoot,
        onSetAutoConnect = ::setAutoConnect,
        onSetKillSwitch = ::setKillSwitch,
        onDisengageKillSwitch = ::disengageKillSwitch,
        onOpenSystemVpnSettings = ::openSystemVpnSettings,
        onSaveSplitTunnel = ::saveSplitTunnel,
        onRefreshInstalledApps = ::refreshInstalledApps,
        onAddSubscription = ::addSubscription,
        onUpdateSubscription = ::updateSubscription,
        onUpdateAllSubscriptions = ::updateAllSubscriptions,
        onToggleSubscriptionAutoUpdate = ::toggleSubscriptionAutoUpdate,
        onRemoveSubscription = ::removeSubscription,
        onSetAutoUpdateCheck = ::setAutoUpdateCheck,
        onCheckForUpdate = { checkForUpdate(silent = false) },
        onDownloadUpdate = ::downloadUpdate,
        onInstallDownloadedApk = ::installDownloadedApk,
        onSkipUpdateVersion = ::skipUpdateVersion,
    )

    // --- Profile Import & Lifecycle ---

    /**
     * Accepts raw profile bytes from clipboard or SAF file picker into the
     * private write-only buffer and runs immediate offline validation.
     * Raw bytes are NEVER copied into ClientUiState.
     */
    fun stageImportBytes(raw: ByteArray, fromClipboard: Boolean) {
        if (_state.value.importState.importing) return
        importGeneration++
        val myGen = importGeneration
        clearImportBufferOnly()
        if (raw.isEmpty()) {
            _state.update { it.copy(importState = ImportUiState()) }
            return
        }
        val copy = raw.copyOf()
        importBuffer = copy
        val summary = Formatters.summarizeImportBuffer(copy)

        _state.update { cur ->
            cur.copy(
                importState = ImportUiState(
                    hasBuffer = true,
                    summary = summary,
                    fromClipboard = fromClipboard,
                    pendingMemoryOnlyConfirm = cur.snapshot.inMemoryOnly,
                )
            )
        }

        val validateCopy = copy.copyOf()
        scope.launch {
            try {
                val strict = withContext(ioDispatcher) {
                    runCatching { gateway.validateProfile(validateCopy, allowExternal = false) }
                        .getOrElse { ValidationResultUi(valid = false, code = "invalid_config", message = Formatters.sanitizeText(it.message)) }
                }
                if (myGen != importGeneration) return@launch
                if (strict.code == "external_listen") {
                    val relaxed = withContext(ioDispatcher) {
                        runCatching { gateway.validateProfile(validateCopy, allowExternal = true) }.getOrNull()
                    }
                    if (myGen != importGeneration) return@launch
                    val listenAddr = relaxed?.socks5?.ifEmpty { relaxed.http } ?: ""
                    val noAuth = relaxed != null && !relaxed.hasAuth
                    _state.update { cur ->
                        if (!cur.importState.hasBuffer || myGen != importGeneration) return@update cur
                        cur.copy(
                            importState = cur.importState.copy(
                                validation = strict,
                                requiresExternalAck = relaxed?.valid == true,
                                externalListenAddress = listenAddr,
                                externalWithoutAuth = noAuth,
                                externalAckChecked = false,
                            )
                        )
                    }
                } else {
                    _state.update { cur ->
                        if (!cur.importState.hasBuffer || myGen != importGeneration) return@update cur
                        cur.copy(
                            importState = cur.importState.copy(
                                validation = strict,
                                requiresExternalAck = false,
                                externalListenAddress = "",
                                externalWithoutAuth = false,
                                externalAckChecked = false,
                            )
                        )
                    }
                }
            } finally {
                Arrays.fill(validateCopy, 0.toByte())
            }
        }
    }

    fun setExternalAckChecked(checked: Boolean) {
        if (_state.value.importState.importing) return
        _state.update { cur ->
            cur.copy(importState = cur.importState.copy(externalAckChecked = checked))
        }
    }

    fun confirmMemoryOnlyImport() {
        if (_state.value.importState.importing) return
        _state.update { cur ->
            cur.copy(importState = cur.importState.copy(pendingMemoryOnlyConfirm = false))
        }
    }

    fun clearImport() {
        if (_state.value.importState.importing) return
        importGeneration++
        clearImportBufferOnly()
        _state.update { it.copy(importState = ImportUiState()) }
    }

    fun commitImport() {
        val buf = importBuffer ?: return
        val impState = _state.value.importState
        if (impState.importing || !impState.canImport || impState.pendingMemoryOnlyConfirm) return
        val allowExternal = impState.requiresExternalAck && impState.externalAckChecked
        val wasClipboard = impState.fromClipboard
        val commitCopy = buf.copyOf()

        _state.update { it.copy(importState = it.importState.copy(importing = true)) }

        scope.launch {
            val result = try {
                withContext(ioDispatcher) {
                    runCatching { gateway.importProfile("", commitCopy, allowExternal) }
                        .getOrElse { ImportCallResult(ok = false, error = Formatters.sanitizeText(it.message)) }
                }
            } finally {
                Arrays.fill(commitCopy, 0.toByte())
            }
            if (result.ok && result.profile != null) {
                importGeneration++
                clearImportBufferOnly()
                if (wasClipboard) {
                    onClearClipboard()
                }
                withContext(ioDispatcher) {
                    runCatching { gateway.setSelectedProfile(result.profile.id) }
                }
                val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(emptyList()) }
                val snap = withContext(ioDispatcher) { runCatching { gateway.snapshot() }.getOrDefault(_state.value.snapshot) }
                _state.update { cur ->
                    cur.copy(
                        profiles = profiles,
                        activeProfileId = result.profile.id,
                        settings = cur.settings.copy(selectedProfileId = result.profile.id),
                        snapshot = snap,
                        banner = computeBanner(snap, cur.banner),
                        importState = ImportUiState(),
                    )
                }
                onSyncBootPreferences(_state.value.settings)
                val toast = if (wasClipboard) {
                    toastStrings.importedClipboardCleared(result.profile.name)
                } else {
                    toastStrings.imported(result.profile.name)
                }
                showToast(toast)
            } else {
                _state.update { cur ->
                    cur.copy(
                        importState = cur.importState.copy(
                            importing = false,
                            validation = ValidationResultUi(
                                valid = false,
                                code = result.code,
                                field = result.field,
                                message = result.error,
                            ),
                        )
                    )
                }
            }
        }
    }

    fun renameProfile(id: String, newName: String) {
        val clean = Formatters.sanitizeText(newName).trim()
        if (clean.isEmpty()) return
        scope.launch {
            val ok = withContext(ioDispatcher) {
                runCatching { gateway.renameProfile(id, clean) }.isSuccess
            }
            if (ok) {
                refreshAll()
            } else {
                showToast(toastStrings.renameFailed())
            }
        }
    }

    fun deleteProfile(id: String) {
        val cur = _state.value
        if (cur.isSessionActive && cur.snapshot.profileId == id) {
            showToast(toastStrings.disconnectToDelete())
            return
        }
        scope.launch {
            val res = withContext(ioDispatcher) { runCatching { gateway.deleteProfile(id) } }
            if (res.isSuccess) {
                refreshAll()
                showToast(toastStrings.profileDeleted())
            } else {
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { toastStrings.deleteFailed() })
            }
        }
    }

    fun retrySecureStorage() {
        scope.launch {
            val recovered = withContext(ioDispatcher) { runCatching { gateway.retrySecureStorage() }.getOrDefault(false) }
            refreshAll()
            if (recovered) {
                showToast(toastStrings.storageActive())
            } else {
                showToast(toastStrings.storageStillUnavailable())
            }
        }
    }

    fun selectDiagnoseServer(index: Int) {
        _state.update { cur ->
            cur.copy(diagnosticsState = cur.diagnosticsState.copy(selectedServerIndex = index))
        }
    }

    fun probeServer(serverIndex: Int) {
        val profileId = _state.value.activeProfile?.id ?: return
        if (serverIndex in _state.value.diagnosticsState.probingIndices) return

        _state.update { cur ->
            cur.copy(
                diagnosticsState = cur.diagnosticsState.copy(
                    probingIndices = cur.diagnosticsState.probingIndices + serverIndex
                )
            )
        }

        scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching { gateway.probe(profileId, serverIndex) }
                    .getOrElse { ProbeResultUi(serverIndex, "", false, 0L, Formatters.sanitizeText(it.message)) }
            }
            _state.update { cur ->
                cur.copy(
                    diagnosticsState = cur.diagnosticsState.copy(
                        probingIndices = cur.diagnosticsState.probingIndices - serverIndex,
                        probeResults = cur.diagnosticsState.probeResults + (serverIndex to res),
                    )
                )
            }
            refreshSnapshot()
        }
    }

    fun runOrCancelDiagnose() {
        val diag = _state.value.diagnosticsState
        if (diag.diagnoseRunning) {
            cancelDiagnose()
            return
        }
        val profile = _state.value.activeProfile ?: return
        val serverIndex = diag.selectedServerIndex.coerceIn(0, (profile.serverCount - 1).coerceAtLeast(0))

        _state.update { cur ->
            cur.copy(
                diagnosticsState = cur.diagnosticsState.copy(
                    diagnoseRunning = true,
                    diagnoseStep = 0,
                    diagnoseTotal = 6,
                    diagnoseStepLabel = "starting",
                    diagnoseCancelled = false,
                    diagnosePassed = null,
                )
            )
        }

        diagnoseJob?.cancel()
        diagnoseJob = scope.launch {
            val res = withContext(ioDispatcher) {
                runCatching {
                    gateway.diagnose(profile.id, serverIndex) { step, total, label ->
                        _state.update { cur ->
                            cur.copy(
                                diagnosticsState = cur.diagnosticsState.copy(
                                    diagnoseStep = step,
                                    diagnoseTotal = total,
                                    diagnoseStepLabel = label,
                                )
                            )
                        }
                    }
                }.getOrElse {
                    DiagnoseResultUi(
                        serverIndex = serverIndex,
                        serverName = profile.serverNames.getOrElse(serverIndex) { "server-${serverIndex + 1}" },
                        connected = false,
                        handshakeMs = 0L,
                        throughputMibS = 0.0,
                        report = "",
                        error = Formatters.sanitizeText(it.message),
                    )
                }
            }

            val curSnap = _state.value.snapshot
            val reportText = buildSanitizedReport(
                version = _state.value.versionLabel,
                abi = _state.value.abiLabel,
                sessionId = curSnap.sessionId,
                res = res,
            )
            _state.update { cur ->
                cur.copy(
                    diagnosticsState = cur.diagnosticsState.copy(
                        diagnoseRunning = false,
                        diagnoseStep = if (res.cancelled) cur.diagnosticsState.diagnoseStep else cur.diagnosticsState.diagnoseTotal,
                        diagnoseStepLabel = if (res.cancelled) "cancelled" else "done",
                        diagnoseReport = reportText,
                        diagnosePassed = if (res.cancelled) null else res.connected,
                        diagnoseCancelled = res.cancelled,
                    )
                )
            }
            refreshSnapshot()
        }
    }

    fun cancelDiagnose() {
        scope.launch(ioDispatcher) {
            runCatching { gateway.cancelDiagnose() }
        }
    }

    // --- Diagnostics Tabs, Filtered Logs & Redacted Bundle Export ---

    fun selectDiagnosticsTab(tab: DiagnosticsTab) {
        _state.update { it.copy(activeDiagnosticsTab = tab) }
        if (tab == DiagnosticsTab.LOGS) {
            refreshLogs()
        }
    }

    fun setLogLevelFilter(level: String) {
        val normalized = when (level.trim().lowercase()) {
            "info" -> "info"
            "warn", "warning" -> "warn"
            "error", "err" -> "error"
            else -> ""
        }
        _state.update { it.copy(logLevelFilter = normalized) }
        refreshLogs()
    }

    fun setLogQuery(query: String) {
        _state.update { it.copy(logQuery = query) }
        refreshLogs()
    }

    fun refreshLogs() {
        val level = _state.value.logLevelFilter
        val query = _state.value.logQuery
        scope.launch {
            val entries = withContext(ioDispatcher) {
                runCatching { gateway.getLogs(level, query) }.getOrDefault(emptyList())
            }
            _state.update { cur ->
                if (cur.logLevelFilter == level && cur.logQuery == query) {
                    cur.copy(logs = entries)
                } else {
                    cur
                }
            }
        }
    }

    fun clearLogs() {
        scope.launch {
            withContext(ioDispatcher) {
                runCatching { gateway.clearLogs() }
            }
            _state.update { it.copy(logs = emptyList()) }
            showToast(toastStrings.logsCleared())
        }
    }

    fun copyFilteredLogs() {
        val entries = _state.value.logs
        if (entries.isEmpty()) return
        val formatted = entries.joinToString("\n") { e ->
            val timeShort = e.time.substringAfter('T').substringBefore('Z').take(8).ifEmpty { e.time }
            val lvl = e.level.uppercase().padEnd(5)
            Formatters.sanitizeText("$timeShort [$lvl] ${e.component}: ${e.message}")
        }
        onCopyLogsText(formatted)
        showToast(toastStrings.logsCopied())
    }

    fun exportDiagnosticBundle() {
        val diagText = _state.value.diagnosticsState.diagnoseReport
        scope.launch {
            val bundle = withContext(ioDispatcher) {
                runCatching { gateway.exportDiagnosticBundle(diagText) }.getOrDefault("")
            }
            val trimmed = bundle.trim()
            val hasError = trimmed.isEmpty() || (trimmed.startsWith("{\"error\"") && !trimmed.contains("\"schema_version\""))
            if (hasError) {
                showToast(toastStrings.bundleExportFailed())
            } else {
                onShareDiagnosticBundle(Formatters.sanitizeText(trimmed))
            }
        }
    }

    fun buildDiagnosticsActions(onCopyReport: (String) -> Unit): DiagnosticsActions =
        DiagnosticsActions(
            onSelectServer = ::selectDiagnoseServer,
            onProbeServer = ::probeServer,
            onRunOrCancelDiagnose = ::runOrCancelDiagnose,
            onCopyReport = onCopyReport,
            onSelectDiagnosticsTab = ::selectDiagnosticsTab,
            onSetLogLevelFilter = ::setLogLevelFilter,
            onSetLogQuery = ::setLogQuery,
            onClearLogs = ::clearLogs,
            onCopyLogs = ::copyFilteredLogs,
            onExportDiagnosticBundle = ::exportDiagnosticBundle,
        )

    fun showToast(message: String) {
        val clean = Formatters.sanitizeText(message)
        toastJob?.cancel()
        _state.update { it.copy(toastMessage = clean) }
        toastJob = scope.launch {
            delay(3_200L)
            _state.update { cur ->
                if (cur.toastMessage == clean) cur.copy(toastMessage = null) else cur
            }
        }
    }

    fun clearSensitiveBuffers() {
        clearImportBufferOnly()
    }

    private fun clearImportBufferOnly() {
        importBuffer?.let { Arrays.fill(it, 0) }
        importBuffer = null
    }

    private fun computeBanner(snap: SnapshotUi, current: BannerUi?): BannerUi? {
        if (snap.inMemoryOnly) {
            return BannerUi(
                tone = BannerTone.WARNING,
                message = "Secure storage unavailable · profiles are kept in memory and lost on exit.",
                actionLabel = "Retry",
                actionType = BannerAction.RETRY_STORAGE,
            )
        }
        return if (current?.actionType == BannerAction.RETRY_STORAGE) null else current
    }

    private fun buildSanitizedReport(
        version: String,
        abi: String,
        sessionId: Long,
        res: DiagnoseResultUi,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("client     $version · android/$abi")
        if (sessionId > 0L) {
            sb.appendLine("session    $sessionId")
        }
        sb.appendLine("server     ${res.serverName} (#${res.serverIndex + 1})")
        if (res.report.isNotBlank()) {
            sb.appendLine(res.report.trimEnd())
        }
        val statusWord = when {
            res.cancelled -> "CANCELLED"
            res.connected -> "PASS"
            else -> "FAIL"
        }
        if (res.handshakeMs > 0L) {
            sb.appendLine("handshake  ${Formatters.formatLatency(res.handshakeMs)}")
        }
        if (res.error.isNotBlank() && !res.cancelled) {
            sb.appendLine("error      ${res.error}")
        }
        sb.append("result     $statusWord")
        return Formatters.sanitizeText(sb.toString())
    }
}
