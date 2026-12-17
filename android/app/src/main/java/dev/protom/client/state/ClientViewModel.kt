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
class ClientStateController(
    private val gateway: ControllerGateway,
    private val scope: CoroutineScope,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val onStartVpnRequested: (profileId: String) -> Unit = {},
    private val onStopVpnRequested: () -> Unit = {},
    private val onClearClipboard: () -> Unit = {},
    abiLabel: String = "arm64-v8a",
) {
    private val _state = MutableStateFlow(
        ClientUiState(
            versionLabel = "v${gateway.version()}",
            abiLabel = abiLabel,
        )
    )
    val state: StateFlow<ClientUiState> = _state.asStateFlow()

    // Private write-only secret buffer; NEVER exposed in ClientUiState.
    private var importBuffer: ByteArray? = null
    private var lastObservedSessionId: Long = 0L
    private var toastJob: Job? = null
    private var diagnoseJob: Job? = null

    fun refreshAll() {
        scope.launch {
            val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(emptyList()) }
            val snap = withContext(ioDispatcher) { runCatching { gateway.snapshot() }.getOrDefault(SnapshotUi()) }
            if (snap.sessionId > lastObservedSessionId) {
                lastObservedSessionId = snap.sessionId
            }
            _state.update { cur ->
                val activeId = when {
                    cur.activeProfileId != null && profiles.any { it.id == cur.activeProfileId } -> cur.activeProfileId
                    snap.profileId.isNotEmpty() && profiles.any { it.id == snap.profileId } -> snap.profileId
                    else -> profiles.firstOrNull()?.id
                }
                cur.copy(
                    profiles = profiles,
                    activeProfileId = activeId,
                    snapshot = snap,
                    banner = computeBanner(snap, cur.banner),
                )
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
            _state.update { cur ->
                cur.copy(
                    snapshot = snap,
                    banner = computeBanner(snap, cur.banner),
                    activeProfileNeedsReconnect = if (snap.state == SessionState.IDLE) false else cur.activeProfileNeedsReconnect,
                )
            }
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
            val updatedSnap = cur.snapshot.copy(
                sessionId = event.session,
                state = event.state,
                serverState = event.server,
                lastError = errMsg,
                lastErrorCode = errCode,
            )
            cur.copy(
                snapshot = updatedSnap,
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
            showToast("Already starting")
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
        if (sheet == ActiveSheet.PROFILES) {
            refreshAll()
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
                diagnosticsState = if (changed) DiagnosticsUiState() else cur.diagnosticsState,
            )
        }
    }

    /**
     * Accepts raw profile bytes from clipboard or SAF file picker into the
     * private write-only buffer and runs immediate offline validation.
     * Raw bytes are NEVER copied into ClientUiState.
     */
    fun stageImportBytes(raw: ByteArray, fromClipboard: Boolean) {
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

        scope.launch {
            val strict = withContext(ioDispatcher) {
                runCatching { gateway.validateProfile(copy, allowExternal = false) }
                    .getOrElse { ValidationResultUi(valid = false, code = "invalid_config", message = Formatters.sanitizeText(it.message)) }
            }
            if (strict.code == "external_listen") {
                val relaxed = withContext(ioDispatcher) {
                    runCatching { gateway.validateProfile(copy, allowExternal = true) }.getOrNull()
                }
                val listenAddr = relaxed?.socks5?.ifEmpty { relaxed.http } ?: ""
                val noAuth = relaxed != null && !relaxed.hasAuth
                _state.update { cur ->
                    if (!cur.importState.hasBuffer) return@update cur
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
                    if (!cur.importState.hasBuffer) return@update cur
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
        }
    }

    fun setExternalAckChecked(checked: Boolean) {
        _state.update { cur ->
            cur.copy(importState = cur.importState.copy(externalAckChecked = checked))
        }
    }

    fun confirmMemoryOnlyImport() {
        _state.update { cur ->
            cur.copy(importState = cur.importState.copy(pendingMemoryOnlyConfirm = false))
        }
    }

    fun clearImport() {
        clearImportBufferOnly()
        _state.update { it.copy(importState = ImportUiState()) }
    }

    fun commitImport() {
        val buf = importBuffer ?: return
        val impState = _state.value.importState
        if (!impState.canImport || impState.pendingMemoryOnlyConfirm) return
        val allowExternal = impState.requiresExternalAck && impState.externalAckChecked
        val wasClipboard = impState.fromClipboard

        _state.update { it.copy(importState = it.importState.copy(importing = true)) }

        scope.launch {
            val result = withContext(ioDispatcher) {
                runCatching { gateway.importProfile("", buf, allowExternal) }
                    .getOrElse { ImportCallResult(ok = false, error = Formatters.sanitizeText(it.message)) }
            }
            if (result.ok && result.profile != null) {
                clearImportBufferOnly()
                if (wasClipboard) {
                    onClearClipboard()
                }
                val profiles = withContext(ioDispatcher) { runCatching { gateway.listProfiles() }.getOrDefault(emptyList()) }
                val snap = withContext(ioDispatcher) { runCatching { gateway.snapshot() }.getOrDefault(_state.value.snapshot) }
                _state.update { cur ->
                    cur.copy(
                        profiles = profiles,
                        activeProfileId = result.profile.id,
                        snapshot = snap,
                        banner = computeBanner(snap, cur.banner),
                        importState = ImportUiState(),
                    )
                }
                val toast = if (wasClipboard) {
                    "Imported \"${result.profile.name}\" · clipboard cleared"
                } else {
                    "Imported \"${result.profile.name}\""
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
                showToast("Rename failed")
            }
        }
    }

    fun deleteProfile(id: String) {
        val cur = _state.value
        if (cur.isSessionActive && cur.snapshot.profileId == id) {
            showToast("Disconnect to delete")
            return
        }
        scope.launch {
            val res = withContext(ioDispatcher) { runCatching { gateway.deleteProfile(id) } }
            if (res.isSuccess) {
                refreshAll()
                showToast("Profile deleted")
            } else {
                showToast(Formatters.sanitizeText(res.exceptionOrNull()?.message).ifEmpty { "Delete failed" })
            }
        }
    }

    fun retrySecureStorage() {
        scope.launch {
            val recovered = withContext(ioDispatcher) { runCatching { gateway.retrySecureStorage() }.getOrDefault(false) }
            refreshAll()
            if (recovered) {
                showToast("Secure storage active")
            } else {
                showToast("Secure storage still unavailable")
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
