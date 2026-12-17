package dev.protom.client.state

import mobile.Controller
import mobile.ProgressListener
import org.json.JSONArray
import org.json.JSONObject

/**
 * Clean Kotlin boundary over Go's mobile.Controller so ClientViewModel and
 * JSON parsers are fully unit-testable without native JNI libraries.
 */
interface ControllerGateway {
    fun listProfiles(): List<ProfileMetaUi>
    fun validateProfile(raw: ByteArray, allowExternal: Boolean = false): ValidationResultUi
    fun importProfile(name: String, raw: ByteArray, allowExternal: Boolean = false): ImportCallResult
    fun renameProfile(id: String, newName: String)
    fun deleteProfile(id: String)
    fun snapshot(): SnapshotUi
    fun probe(profileId: String, serverIndex: Int): ProbeResultUi
    fun diagnose(
        profileId: String,
        serverIndex: Int,
        onProgress: (step: Int, total: Int, label: String) -> Unit,
    ): DiagnoseResultUi
    fun cancelDiagnose()
    fun inMemoryOnly(): Boolean
    fun storageMode(): String
    fun retrySecureStorage(): Boolean
    fun version(): String
}

data class ImportCallResult(
    val ok: Boolean,
    val profile: ProfileMetaUi? = null,
    val code: String = "",
    val field: String = "",
    val error: String = "",
)

object MobileJsonParser {

    fun parseProfiles(jsonText: String): List<ProfileMetaUi> {
        val arr = runCatching { JSONArray(jsonText) }.getOrNull() ?: return emptyList()
        val out = ArrayList<ProfileMetaUi>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val namesArr = obj.optJSONArray("server_names")
            val names = buildList {
                if (namesArr != null) {
                    for (j in 0 until namesArr.length()) {
                        add(Formatters.sanitizeText(namesArr.optString(j)))
                    }
                }
            }
            out.add(
                ProfileMetaUi(
                    id = obj.optString("id"),
                    name = Formatters.sanitizeText(obj.optString("name")),
                    serverCount = obj.optInt("server_count", names.size),
                    serverNames = names,
                    balanceMode = obj.optString("balance_mode", "site").ifEmpty { "site" },
                    hasAuth = obj.optBoolean("has_auth", false),
                    allowExternalListen = obj.optBoolean("allow_external_listen", false),
                )
            )
        }
        return out
    }

    fun parseValidation(jsonText: String): ValidationResultUi {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return ValidationResultUi(valid = false, code = "invalid_json", message = "Invalid response")
        val summary = obj.optJSONObject("summary")
        return ValidationResultUi(
            valid = obj.optBoolean("valid", false),
            code = obj.optString("code"),
            field = obj.optString("field"),
            message = Formatters.sanitizeText(obj.optString("message")),
            serverCount = summary?.optInt("server_count", 0) ?: 0,
            balanceMode = summary?.optString("balance_mode", "site") ?: "",
            socks5 = summary?.optString("socks5") ?: "",
            http = summary?.optString("http") ?: "",
            hasAuth = summary?.optBoolean("has_auth", false) ?: false,
        )
    }

    fun parseImportResult(jsonText: String): ImportCallResult {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return ImportCallResult(ok = false, code = "invalid_json", error = "Invalid import response")
        val ok = obj.optBoolean("ok", false)
        val profObj = obj.optJSONObject("profile")
        val profile = if (profObj != null) {
            parseProfiles(JSONArray().put(profObj).toString()).firstOrNull()
        } else {
            null
        }
        return ImportCallResult(
            ok = ok,
            profile = profile,
            code = obj.optString("code"),
            field = obj.optString("field"),
            error = Formatters.sanitizeText(obj.optString("error")),
        )
    }

    fun parseSnapshot(jsonText: String): SnapshotUi {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull() ?: return SnapshotUi()
        val countersObj = obj.optJSONObject("counters")
        val counters = if (countersObj != null) {
            CountersUi(
                payloadTxBytes = countersObj.optLong("payload_tx_bytes", 0L),
                payloadRxBytes = countersObj.optLong("payload_rx_bytes", 0L),
                transportTxBytes = countersObj.optLong("transport_tx_bytes", 0L),
                transportRxBytes = countersObj.optLong("transport_rx_bytes", 0L),
                directUdpTxBytes = countersObj.optLong("direct_udp_tx_bytes", 0L),
                directUdpRxBytes = countersObj.optLong("direct_udp_rx_bytes", 0L),
                poolConns = countersObj.optInt("pool_conns", 0),
                activeStreams = countersObj.optInt("active_streams", 0),
                cutoffLimit = countersObj.optInt("cutoff_limit", 0),
                failures = countersObj.optInt("failures", 0),
                cooling = countersObj.optInt("cooling", 0),
            )
        } else {
            CountersUi()
        }

        val serversArr = obj.optJSONArray("servers")
        val servers = buildList {
            if (serversArr != null) {
                for (i in 0 until serversArr.length()) {
                    val s = serversArr.optJSONObject(i) ?: continue
                    add(
                        ServerSnapshotUi(
                            index = s.optInt("index", i),
                            name = Formatters.sanitizeText(s.optString("name")),
                            state = ServerHealth.fromWire(s.optString("state")),
                            latencyMs = s.optLong("latency_ms", 0L),
                            poolConns = s.optInt("pool_conns", 0),
                            activeStreams = s.optInt("active_streams", 0),
                            cutoffLimit = s.optInt("cutoff_limit", 0),
                            failures = s.optInt("failures", 0),
                            cooling = s.optBoolean("cooling", false),
                        )
                    )
                }
            }
        }

        val rawErr = Formatters.sanitizeText(obj.optString("last_error"))
        val (errMsg, errCode) = if (rawErr.isNotEmpty()) Formatters.classifyError(rawErr) else ("" to "")

        return SnapshotUi(
            version = obj.optInt("version", 1),
            sessionId = obj.optLong("session_id", 0L),
            state = SessionState.fromWire(obj.optString("state")),
            profileId = obj.optString("profile_id"),
            profileName = Formatters.sanitizeText(obj.optString("profile_name")),
            serverState = ServerHealth.fromWire(obj.optString("server_state")),
            lastError = errMsg,
            lastErrorCode = errCode,
            uptimeSec = obj.optLong("uptime_sec", 0L),
            mtu = obj.optInt("mtu", 1500),
            dnsAddr = obj.optString("dns_addr", "198.18.0.2"),
            ipv6Policy = obj.optString("ipv6_policy", "block"),
            storageMode = obj.optString("storage_mode", "keystore"),
            inMemoryOnly = obj.optBoolean("in_memory_only", false),
            counters = counters,
            servers = servers,
        )
    }

    fun parseEvent(jsonText: String): LifecycleEventUi? {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull() ?: return null
        val version = obj.optInt("version", 0)
        if (version != 1) return null
        return LifecycleEventUi(
            version = version,
            session = obj.optLong("session", 0L),
            state = SessionState.fromWire(obj.optString("state")),
            server = ServerHealth.fromWire(obj.optString("server")),
            error = Formatters.sanitizeText(obj.optString("error")),
        )
    }

    fun parseProbe(jsonText: String): ProbeResultUi {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return ProbeResultUi(0, "", false, 0L, "Invalid probe response")
        return ProbeResultUi(
            serverIndex = obj.optInt("server_index", 0),
            serverName = Formatters.sanitizeText(obj.optString("server_name")),
            reachable = obj.optBoolean("reachable", false),
            latencyMs = obj.optLong("latency_ms", 0L),
            error = Formatters.sanitizeText(obj.optString("error")),
        )
    }

    fun parseDiagnose(jsonText: String): DiagnoseResultUi {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return DiagnoseResultUi(0, "", false, 0L, 0.0, "", "Invalid diagnose response")
        val err = Formatters.sanitizeText(obj.optString("error"))
        val cancelled = err.lowercase().contains("cancel")
        return DiagnoseResultUi(
            serverIndex = obj.optInt("server_index", 0),
            serverName = Formatters.sanitizeText(obj.optString("server_name")),
            connected = obj.optBoolean("connected", false),
            handshakeMs = obj.optLong("handshake_ms", 0L),
            throughputMibS = obj.optDouble("throughput_mib_s", 0.0),
            report = Formatters.sanitizeText(obj.optString("report")),
            error = err,
            cancelled = cancelled,
        )
    }
}

class MobileControllerGateway(
    private val controllerProvider: () -> Controller?,
    private val retryStorageFn: () -> Boolean,
) : ControllerGateway {

    private fun ctrl(): Controller =
        controllerProvider() ?: throw IllegalStateException("Controller unavailable")

    override fun listProfiles(): List<ProfileMetaUi> =
        MobileJsonParser.parseProfiles(ctrl().listProfiles())

    override fun validateProfile(raw: ByteArray, allowExternal: Boolean): ValidationResultUi =
        MobileJsonParser.parseValidation(ctrl().validateProfileWithOptions(raw, allowExternal))

    override fun importProfile(name: String, raw: ByteArray, allowExternal: Boolean): ImportCallResult =
        MobileJsonParser.parseImportResult(ctrl().importProfileWithOptions(name, raw, allowExternal))

    override fun renameProfile(id: String, newName: String) {
        ctrl().renameProfile(id, newName)
    }

    override fun deleteProfile(id: String) {
        ctrl().deleteProfile(id)
    }

    override fun snapshot(): SnapshotUi =
        MobileJsonParser.parseSnapshot(ctrl().snapshotJSON())

    override fun probe(profileId: String, serverIndex: Int): ProbeResultUi =
        MobileJsonParser.parseProbe(ctrl().probe(profileId, serverIndex))

    override fun diagnose(
        profileId: String,
        serverIndex: Int,
        onProgress: (step: Int, total: Int, label: String) -> Unit,
    ): DiagnoseResultUi {
        val listener = ProgressListener { step, total, label ->
            onProgress(step, total, Formatters.sanitizeText(label))
        }
        return MobileJsonParser.parseDiagnose(ctrl().diagnoseWithProgress(profileId, serverIndex, listener))
    }

    override fun cancelDiagnose() {
        controllerProvider()?.cancelDiagnose()
    }

    override fun inMemoryOnly(): Boolean = controllerProvider()?.inMemoryOnly() ?: true

    override fun storageMode(): String = controllerProvider()?.storageMode() ?: "memory"

    override fun retrySecureStorage(): Boolean = retryStorageFn()

    override fun version(): String = runCatching { mobile.Mobile.version() }.getOrDefault("1.0.0")
}
