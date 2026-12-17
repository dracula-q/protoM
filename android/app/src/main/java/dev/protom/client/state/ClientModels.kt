package dev.protom.client.state

enum class SessionState(val wireValue: String) {
    IDLE("idle"),
    STARTING("starting"),
    RUNNING("running"),
    STOPPING("stopping"),
    FAILED("failed");

    companion object {
        fun fromWire(value: String?): SessionState =
            entries.firstOrNull { it.wireValue == value } ?: IDLE
    }
}

enum class ServerHealth(val wireValue: String) {
    UNKNOWN("unknown"),
    OK("ok"),
    DEGRADED("degraded"),
    FAILED("failed");

    companion object {
        fun fromWire(value: String?): ServerHealth =
            entries.firstOrNull { it.wireValue == value } ?: UNKNOWN
    }
}

enum class SplitTunnelMode(val wireValue: String) {
    DISABLED("disabled"),
    EXCLUDE("exclude"),
    INCLUDE("include");

    companion object {
        fun fromWire(value: String?): SplitTunnelMode = when (value?.trim()?.lowercase()) {
            "exclude", "bypass" -> EXCLUDE
            "include", "only" -> INCLUDE
            else -> DISABLED
        }
    }
}

data class SplitTunnelUi(
    val mode: SplitTunnelMode = SplitTunnelMode.DISABLED,
    val domains: List<String> = emptyList(),
    val cidrs: List<String> = emptyList(),
    val apps: List<String> = emptyList(),
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
)

data class SubscriptionUi(
    val id: String,
    val name: String,
    val url: String,
    val autoUpdate: Boolean = true,
    val intervalHours: Int = 24,
    val lastUpdated: String = "",
    val lastError: String = "",
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val expireUnix: Long = 0L,
) {
    val usedBytes: Long
        get() = (uploadBytes + downloadBytes).coerceAtLeast(0L)

    val usageFraction: Float?
        get() = if (totalBytes > 0L) (usedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f) else null
}

data class SettingsUi(
    val selectedProfileId: String = "",
    val startOnBoot: Boolean = false,
    val autoConnect: Boolean = false,
    val killSwitch: Boolean = false,
    val language: String = "auto",
    val splitTunnel: SplitTunnelUi = SplitTunnelUi(),
    val autoUpdateCheck: Boolean = true,
    val updateRepo: String = "protom-vpn/protom",
    val updateEndpoint: String = "",
    val skippedVersion: String = "",
)

data class ReleaseInfoUi(
    val updateAvailable: Boolean = false,
    val currentVersion: String = "",
    val version: String = "",
    val releaseNotes: String = "",
    val publishedAt: String = "",
    val assetName: String = "",
    val assetUrl: String = "",
    val assetSize: Long = 0L,
    val checksumsUrl: String = "",
    val htmlUrl: String = "",
    val rawJson: String = "",
)

data class UpdateUiState(
    val currentVersion: String = "1.0.0",
    val checking: Boolean = false,
    val downloading: Boolean = false,
    val downloadProgress: Float = 0f,
    val downloadedApkPath: String? = null,
    val release: ReleaseInfoUi? = null,
    val error: String = "",
    val checkedOnce: Boolean = false,
) {
    val hasAvailableUpdate: Boolean
        get() = release != null && release.updateAvailable
}

data class SubscriptionsUiState(
    val items: List<SubscriptionUi> = emptyList(),
    val adding: Boolean = false,
    val updatingIds: Set<String> = emptySet(),
    val updatingAll: Boolean = false,
    val error: String = "",
)

data class ProfileMetaUi(
    val id: String,
    val name: String,
    val serverCount: Int,
    val serverNames: List<String>,
    val balanceMode: String,
    val hasAuth: Boolean,
    val allowExternalListen: Boolean,
    val subscriptionId: String = "",
)

data class ServerSnapshotUi(
    val index: Int,
    val name: String,
    val state: ServerHealth,
    val latencyMs: Long,
    val poolConns: Int,
    val activeStreams: Int,
    val cutoffLimit: Int,
    val failures: Int,
    val cooling: Boolean,
)

data class CountersUi(
    val payloadTxBytes: Long = 0L,
    val payloadRxBytes: Long = 0L,
    val transportTxBytes: Long = 0L,
    val transportRxBytes: Long = 0L,
    val directUdpTxBytes: Long = 0L,
    val directUdpRxBytes: Long = 0L,
    val poolConns: Int = 0,
    val activeStreams: Int = 0,
    val cutoffLimit: Int = 0,
    val failures: Int = 0,
    val cooling: Int = 0,
) {
    val totalWireTxBytes: Long get() = transportTxBytes + directUdpTxBytes
    val totalWireRxBytes: Long get() = transportRxBytes + directUdpRxBytes
}

data class SnapshotUi(
    val version: Int = 1,
    val sessionId: Long = 0L,
    val state: SessionState = SessionState.IDLE,
    val profileId: String = "",
    val profileName: String = "",
    val serverState: ServerHealth = ServerHealth.UNKNOWN,
    val lastError: String = "",
    val lastErrorCode: String = "",
    val uptimeSec: Long = 0L,
    val mtu: Int = 1500,
    val dnsAddr: String = "198.18.0.2",
    val ipv6Policy: String = "block",
    val storageMode: String = "keystore",
    val inMemoryOnly: Boolean = false,
    val killSwitchActive: Boolean = false,
    val counters: CountersUi = CountersUi(),
    val servers: List<ServerSnapshotUi> = emptyList(),
)

data class LifecycleEventUi(
    val version: Int,
    val session: Long,
    val state: SessionState,
    val server: ServerHealth,
    val error: String,
    val killSwitchActive: Boolean = false,
    val notice: String = "",
)

data class ValidationResultUi(
    val valid: Boolean,
    val code: String = "",
    val field: String = "",
    val message: String = "",
    val serverCount: Int = 0,
    val balanceMode: String = "",
    val socks5: String = "",
    val http: String = "",
    val hasAuth: Boolean = false,
)

data class ProbeResultUi(
    val serverIndex: Int,
    val serverName: String,
    val reachable: Boolean,
    val latencyMs: Long,
    val error: String = "",
)

data class DiagnoseResultUi(
    val serverIndex: Int,
    val serverName: String,
    val connected: Boolean,
    val handshakeMs: Long,
    val throughputMibS: Double,
    val report: String,
    val error: String = "",
    val cancelled: Boolean = false,
)

enum class ActiveSheet {
    NONE,
    PROFILES,
    DIAGNOSTICS,
    SETTINGS,
}

enum class SettingsTab {
    GENERAL,
    NETWORK,
    SUBSCRIPTIONS,
    UPDATES,
}

enum class DiagnosticsTab {
    DIAGNOSTICS,
    LOGS,
}

data class TrafficSampleUi(
    val timestampMs: Long,
    val txBps: Double,
    val rxBps: Double,
)

data class LogEntryUi(
    val seq: Long,
    val time: String,
    val level: String,
    val component: String,
    val message: String,
)

/**
 * Strongly typed callback bundle passed from MainActivity to DiagnosticsSheet.
 */
data class DiagnosticsActions(
    val onSelectServer: (Int) -> Unit,
    val onProbeServer: (Int) -> Unit,
    val onRunOrCancelDiagnose: () -> Unit,
    val onCopyReport: (String) -> Unit,
    val onSelectDiagnosticsTab: (DiagnosticsTab) -> Unit,
    val onSetLogLevelFilter: (String) -> Unit,
    val onSetLogQuery: (String) -> Unit,
    val onClearLogs: () -> Unit,
    val onCopyLogs: () -> Unit,
    val onExportDiagnosticBundle: () -> Unit,
)

enum class BannerTone {
    WARNING,
    DANGER,
}

data class BannerUi(
    val tone: BannerTone,
    val message: String,
    val actionLabel: String? = null,
    val actionType: BannerAction = BannerAction.NONE,
)

enum class BannerAction {
    NONE,
    RETRY_STORAGE,
    DISENGAGE_KILL_SWITCH,
    OPEN_UPDATES,
    DISMISS,
}

/**
 * Strongly typed callback bundle passed from MainActivity to SettingsSheet.
 */
data class SettingsActions(
    val onSelectTab: (SettingsTab) -> Unit,
    val onSetLanguage: (String) -> Unit,
    val onSetStartOnBoot: (Boolean) -> Unit,
    val onSetAutoConnect: (Boolean) -> Unit,
    val onSetKillSwitch: (Boolean) -> Unit,
    val onDisengageKillSwitch: () -> Unit,
    val onOpenSystemVpnSettings: () -> Unit,
    val onSaveSplitTunnel: (SplitTunnelUi) -> Unit,
    val onRefreshInstalledApps: () -> Unit,
    val onAddSubscription: (name: String, url: String, autoUpdate: Boolean, intervalHours: Int) -> Unit,
    val onUpdateSubscription: (id: String) -> Unit,
    val onUpdateAllSubscriptions: () -> Unit,
    val onToggleSubscriptionAutoUpdate: (id: String, enabled: Boolean) -> Unit,
    val onRemoveSubscription: (id: String, deleteProfiles: Boolean) -> Unit,
    val onSetAutoUpdateCheck: (Boolean) -> Unit,
    val onCheckForUpdate: () -> Unit,
    val onDownloadUpdate: () -> Unit,
    val onInstallDownloadedApk: () -> Unit,
    val onSkipUpdateVersion: (String) -> Unit,
)

/**
 * Write-only UI state for the profile import panel.
 * IMPORTANT: NEVER holds raw link text, PSK, secrets, or passwords.
 */
data class ImportUiState(
    val hasBuffer: Boolean = false,
    val summary: ImportBufferSummary? = null,
    val validation: ValidationResultUi? = null,
    val requiresExternalAck: Boolean = false,
    val externalListenAddress: String = "",
    val externalWithoutAuth: Boolean = false,
    val externalAckChecked: Boolean = false,
    val pendingMemoryOnlyConfirm: Boolean = false,
    val fromClipboard: Boolean = false,
    val importing: Boolean = false,
) {
    val canImport: Boolean
        get() {
            if (!hasBuffer || importing) return false
            val v = validation ?: return false
            if (requiresExternalAck) return externalAckChecked
            return v.valid
        }
}

data class DiagnosticsUiState(
    val selectedServerIndex: Int = 0,
    val probingIndices: Set<Int> = emptySet(),
    val probeResults: Map<Int, ProbeResultUi> = emptyMap(),
    val diagnoseRunning: Boolean = false,
    val diagnoseStep: Int = 0,
    val diagnoseTotal: Int = 6,
    val diagnoseStepLabel: String = "",
    val diagnoseReport: String = "",
    val diagnosePassed: Boolean? = null,
    val diagnoseCancelled: Boolean = false,
)

data class ClientUiState(
    val profiles: List<ProfileMetaUi> = emptyList(),
    val activeProfileId: String? = null,
    val activeProfileNeedsReconnect: Boolean = false,
    val snapshot: SnapshotUi = SnapshotUi(),
    val banner: BannerUi? = null,
    val toastMessage: String? = null,
    val activeSheet: ActiveSheet = ActiveSheet.NONE,
    val activeSettingsTab: SettingsTab = SettingsTab.GENERAL,
    val importState: ImportUiState = ImportUiState(),
    val diagnosticsState: DiagnosticsUiState = DiagnosticsUiState(),
    val trafficHistory: List<TrafficSampleUi> = emptyList(),
    val logs: List<LogEntryUi> = emptyList(),
    val logLevelFilter: String = "",
    val logQuery: String = "",
    val activeDiagnosticsTab: DiagnosticsTab = DiagnosticsTab.DIAGNOSTICS,
    val settings: SettingsUi = SettingsUi(),
    val killSwitchActive: Boolean = false,
    val installedApps: List<InstalledAppInfo> = emptyList(),
    val loadingInstalledApps: Boolean = false,
    val subscriptionsState: SubscriptionsUiState = SubscriptionsUiState(),
    val updateState: UpdateUiState = UpdateUiState(),
    val versionLabel: String = "v1.0.0",
    val abiLabel: String = "arm64-v8a",
) {
    val activeProfile: ProfileMetaUi?
        get() = profiles.firstOrNull { it.id == activeProfileId } ?: profiles.firstOrNull()

    val isSessionActive: Boolean
        get() = snapshot.state == SessionState.STARTING ||
            snapshot.state == SessionState.RUNNING ||
            snapshot.state == SessionState.STOPPING

    val showUpdatePill: Boolean
        get() = updateState.hasAvailableUpdate &&
            updateState.release?.version?.isNotEmpty() == true &&
            updateState.release.version != settings.skippedVersion
}
