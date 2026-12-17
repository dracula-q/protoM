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

data class ProfileMetaUi(
    val id: String,
    val name: String,
    val serverCount: Int,
    val serverNames: List<String>,
    val balanceMode: String,
    val hasAuth: Boolean,
    val allowExternalListen: Boolean,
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
    val counters: CountersUi = CountersUi(),
    val servers: List<ServerSnapshotUi> = emptyList(),
)

data class LifecycleEventUi(
    val version: Int,
    val session: Long,
    val state: SessionState,
    val server: ServerHealth,
    val error: String,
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
}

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
    DISMISS,
}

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
    val importState: ImportUiState = ImportUiState(),
    val diagnosticsState: DiagnosticsUiState = DiagnosticsUiState(),
    val versionLabel: String = "v1.0.0",
    val abiLabel: String = "arm64-v8a",
) {
    val activeProfile: ProfileMetaUi?
        get() = profiles.firstOrNull { it.id == activeProfileId } ?: profiles.firstOrNull()

    val isSessionActive: Boolean
        get() = snapshot.state == SessionState.STARTING ||
            snapshot.state == SessionState.RUNNING ||
            snapshot.state == SessionState.STOPPING
}
