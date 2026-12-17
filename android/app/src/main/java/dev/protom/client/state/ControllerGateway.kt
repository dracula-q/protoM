package dev.protom.client.state

import mobile.Controller
import mobile.ProgressListener
import org.json.JSONArray
import org.json.JSONObject

/**
 * Clean Kotlin boundary over Go's mobile.Controller so ClientStateController
 * and JSON parsers are fully unit-testable without native JNI libraries.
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

    // Settings, Split Tunneling & Kill Switch
    fun getSettings(): SettingsUi = SettingsUi()
    fun updateSettingsPatch(patchJson: String) {}
    fun setSelectedProfile(profileId: String) {}
    fun setSplitTunnel(splitTunnel: SplitTunnelUi) {}
    fun setKillSwitch(enabled: Boolean) {}
    fun disengageKillSwitch() {}

    // Subscriptions
    fun listSubscriptions(): List<SubscriptionUi> = emptyList()
    fun addSubscription(
        name: String,
        rawUrl: String,
        autoUpdate: Boolean,
        intervalHours: Int,
    ): SubscriptionOpResult = SubscriptionOpResult(ok = false, error = "Unsupported")
    fun updateSubscription(id: String): SubscriptionOpResult =
        SubscriptionOpResult(ok = false, error = "Unsupported")
    fun updateAllSubscriptions(): SubscriptionOpResult =
        SubscriptionOpResult(ok = false, error = "Unsupported")
    fun setSubscriptionAutoUpdate(id: String, enabled: Boolean) {}
    fun removeSubscription(id: String, deleteProfiles: Boolean) {}

    // Updater
    fun checkForUpdate(currentVersion: String): UpdateCheckCallResult =
        UpdateCheckCallResult(ok = false, error = "Unsupported")
    fun downloadUpdate(releaseJson: String, destDir: String): UpdateDownloadCallResult =
        UpdateDownloadCallResult(ok = false, error = "Unsupported")

    // Power / Wake
    fun notifyPowerResume() {}

    // Live throughput sparkline, redacted logs, and diagnostic bundle export
    fun getTrafficHistory(): List<TrafficSampleUi> = emptyList()
    fun getLogs(level: String = "", query: String = ""): List<LogEntryUi> = emptyList()
    fun clearLogs() {}
    fun exportDiagnosticBundle(diagText: String): String = ""
}

data class ImportCallResult(
    val ok: Boolean,
    val profile: ProfileMetaUi? = null,
    val code: String = "",
    val field: String = "",
    val error: String = "",
)

data class SubscriptionSyncSummary(
    val added: Int = 0,
    val updated: Int = 0,
    val removed: Int = 0,
    val total: Int = 0,
    val profileIds: List<String> = emptyList(),
)

data class SubscriptionOpResult(
    val ok: Boolean,
    val subscription: SubscriptionUi? = null,
    val sync: SubscriptionSyncSummary? = null,
    val error: String = "",
)

data class UpdateCheckCallResult(
    val ok: Boolean,
    val release: ReleaseInfoUi? = null,
    val error: String = "",
)

data class UpdateDownloadCallResult(
    val ok: Boolean,
    val path: String = "",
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
                    subscriptionId = obj.optString("subscription_id"),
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
            killSwitchActive = obj.optBoolean("kill_switch_active", false),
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
            killSwitchActive = obj.optBoolean("kill_switch_active", false),
            notice = Formatters.sanitizeText(obj.optString("notice")),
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

    fun parseSettings(jsonText: String): SettingsUi {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull() ?: return SettingsUi()
        val splitObj = obj.optJSONObject("split_tunnel")
        val split = if (splitObj != null) {
            SplitTunnelUi(
                mode = SplitTunnelMode.fromWire(splitObj.optString("mode")),
                domains = readStringList(splitObj.optJSONArray("domains")),
                cidrs = readStringList(splitObj.optJSONArray("cidrs")),
                apps = readStringList(splitObj.optJSONArray("apps")),
            )
        } else {
            SplitTunnelUi()
        }
        return SettingsUi(
            selectedProfileId = obj.optString("selected_profile_id"),
            startOnBoot = obj.optBoolean("autostart", false),
            autoConnect = obj.optBoolean("auto_connect", false),
            killSwitch = obj.optBoolean("kill_switch", false),
            language = BootPreferences.normalizeLanguageCode(obj.optString("language", "auto")),
            splitTunnel = split,
            autoUpdateCheck = obj.optBoolean("auto_update_check", true),
            updateRepo = obj.optString("update_repo", "protom-vpn/protom").ifEmpty { "protom-vpn/protom" },
            updateEndpoint = obj.optString("update_endpoint"),
            skippedVersion = obj.optString("skipped_version"),
        )
    }

    fun serializeSplitTunnel(splitTunnel: SplitTunnelUi): String {
        return JSONObject().apply {
            put("mode", splitTunnel.mode.wireValue)
            put("domains", JSONArray(splitTunnel.domains.map { it.trim() }.filter { it.isNotEmpty() }))
            put("cidrs", JSONArray(splitTunnel.cidrs.map { it.trim() }.filter { it.isNotEmpty() }))
            put("apps", JSONArray(splitTunnel.apps.map { it.trim() }.filter { it.isNotEmpty() }))
        }.toString()
    }

    fun parseSubscriptions(jsonText: String): List<SubscriptionUi> {
        val arr = runCatching { JSONArray(jsonText) }.getOrNull() ?: return emptyList()
        val out = ArrayList<SubscriptionUi>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            parseSubscriptionObject(obj)?.let { out.add(it) }
        }
        return out
    }

    fun parseSubscriptionOpResult(jsonText: String): SubscriptionOpResult {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return SubscriptionOpResult(ok = false, error = "Invalid subscription response")
        val sub = obj.optJSONObject("subscription")?.let { parseSubscriptionObject(it) }
        val syncObj = obj.optJSONObject("sync")
        val sync = if (syncObj != null) {
            SubscriptionSyncSummary(
                added = syncObj.optInt("added", 0),
                updated = syncObj.optInt("updated", 0),
                removed = syncObj.optInt("removed", 0),
                total = syncObj.optInt("total", 0),
                profileIds = readStringList(syncObj.optJSONArray("profile_ids")),
            )
        } else {
            null
        }
        return SubscriptionOpResult(
            ok = obj.optBoolean("ok", false),
            subscription = sub,
            sync = sync,
            error = Formatters.sanitizeText(obj.optString("error")),
        )
    }

    fun parseUpdateCheckResult(jsonText: String): UpdateCheckCallResult {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return UpdateCheckCallResult(ok = false, error = "Invalid update response")
        val relObj = obj.optJSONObject("release")
        val release = if (relObj != null) {
            ReleaseInfoUi(
                updateAvailable = relObj.optBoolean("update_available", false),
                currentVersion = relObj.optString("current_version"),
                version = relObj.optString("version"),
                releaseNotes = relObj.optString("release_notes"),
                publishedAt = relObj.optString("published_at"),
                assetName = relObj.optString("asset_name"),
                assetUrl = relObj.optString("asset_url"),
                assetSize = relObj.optLong("asset_size", 0L),
                checksumsUrl = relObj.optString("checksums_url"),
                htmlUrl = relObj.optString("html_url"),
                rawJson = relObj.toString(),
            )
        } else {
            null
        }
        return UpdateCheckCallResult(
            ok = obj.optBoolean("ok", false),
            release = release,
            error = Formatters.sanitizeText(obj.optString("error")),
        )
    }

    fun parseUpdateDownloadResult(jsonText: String): UpdateDownloadCallResult {
        val obj = runCatching { JSONObject(jsonText) }.getOrNull()
            ?: return UpdateDownloadCallResult(ok = false, error = "Invalid download response")
        return UpdateDownloadCallResult(
            ok = obj.optBoolean("ok", false),
            path = obj.optString("path"),
            error = Formatters.sanitizeText(obj.optString("error")),
        )
    }

    fun parseTrafficHistory(jsonText: String): List<TrafficSampleUi> {
        val arr = runCatching { JSONArray(jsonText) }.getOrNull() ?: return emptyList()
        val out = ArrayList<TrafficSampleUi>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val ts = obj.optLong("timestamp_ms", 0L)
            val tx = obj.optDouble("tx_bps", 0.0).takeIf { it.isFinite() && it >= 0.0 } ?: 0.0
            val rx = obj.optDouble("rx_bps", 0.0).takeIf { it.isFinite() && it >= 0.0 } ?: 0.0
            out.add(TrafficSampleUi(timestampMs = ts, txBps = tx, rxBps = rx))
        }
        return out
    }

    fun parseLogs(jsonText: String): List<LogEntryUi> {
        val arr = runCatching { JSONArray(jsonText) }.getOrNull() ?: return emptyList()
        val out = ArrayList<LogEntryUi>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            out.add(
                LogEntryUi(
                    seq = obj.optLong("seq", 0L),
                    time = obj.optString("time"),
                    level = obj.optString("level", "info").ifEmpty { "info" },
                    component = Formatters.sanitizeText(obj.optString("component")),
                    message = Formatters.sanitizeText(obj.optString("message")),
                )
            )
        }
        return out
    }

    private fun parseSubscriptionObject(obj: JSONObject): SubscriptionUi? {
        val id = obj.optString("id")
        if (id.isEmpty()) return null
        val rawLastUpdated = obj.optString("last_updated")
        val cleanLastUpdated = if (rawLastUpdated.startsWith("0001-01-01")) "" else rawLastUpdated
        return SubscriptionUi(
            id = id,
            name = Formatters.sanitizeText(obj.optString("name")),
            url = Formatters.sanitizeText(obj.optString("url")),
            autoUpdate = obj.optBoolean("auto_update", true),
            intervalHours = obj.optInt("interval_hours", 24),
            lastUpdated = cleanLastUpdated,
            lastError = Formatters.sanitizeText(obj.optString("last_error")),
            uploadBytes = obj.optLong("upload", 0L),
            downloadBytes = obj.optLong("download", 0L),
            totalBytes = obj.optLong("total", 0L),
            expireUnix = obj.optLong("expire", 0L),
        )
    }

    private fun readStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.optString(i).trim()
            if (s.isNotEmpty()) out.add(s)
        }
        return out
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

    override fun getSettings(): SettingsUi =
        MobileJsonParser.parseSettings(ctrl().getSettingsJSON())

    override fun updateSettingsPatch(patchJson: String) {
        ctrl().updateSettingsJSON(patchJson)
    }

    override fun setSelectedProfile(profileId: String) {
        ctrl().setSelectedProfile(profileId)
    }

    override fun setSplitTunnel(splitTunnel: SplitTunnelUi) {
        ctrl().setSplitTunnelJSON(MobileJsonParser.serializeSplitTunnel(splitTunnel))
    }

    override fun setKillSwitch(enabled: Boolean) {
        ctrl().setKillSwitch(enabled)
    }

    override fun disengageKillSwitch() {
        ctrl().disengageKillSwitch()
    }

    override fun listSubscriptions(): List<SubscriptionUi> =
        MobileJsonParser.parseSubscriptions(ctrl().listSubscriptionsJSON())

    override fun addSubscription(
        name: String,
        rawUrl: String,
        autoUpdate: Boolean,
        intervalHours: Int,
    ): SubscriptionOpResult =
        MobileJsonParser.parseSubscriptionOpResult(
            ctrl().addSubscriptionJSON(name, rawUrl, autoUpdate, intervalHours.toLong())
        )

    override fun updateSubscription(id: String): SubscriptionOpResult =
        MobileJsonParser.parseSubscriptionOpResult(ctrl().updateSubscriptionJSON(id))

    override fun updateAllSubscriptions(): SubscriptionOpResult =
        MobileJsonParser.parseSubscriptionOpResult(ctrl().updateAllSubscriptionsJSON())

    override fun setSubscriptionAutoUpdate(id: String, enabled: Boolean) {
        ctrl().setSubscriptionAutoUpdate(id, enabled)
    }

    override fun removeSubscription(id: String, deleteProfiles: Boolean) {
        ctrl().removeSubscription(id, deleteProfiles)
    }

    override fun checkForUpdate(currentVersion: String): UpdateCheckCallResult =
        MobileJsonParser.parseUpdateCheckResult(ctrl().checkForUpdateJSON(currentVersion))

    override fun downloadUpdate(releaseJson: String, destDir: String): UpdateDownloadCallResult =
        MobileJsonParser.parseUpdateDownloadResult(ctrl().downloadUpdateJSON(releaseJson, destDir))

    override fun notifyPowerResume() {
        controllerProvider()?.notifyPowerResume()
    }

    override fun getTrafficHistory(): List<TrafficSampleUi> =
        MobileJsonParser.parseTrafficHistory(ctrl().getTrafficHistoryJSON())

    override fun getLogs(level: String, query: String): List<LogEntryUi> =
        MobileJsonParser.parseLogs(ctrl().getLogsJSON(level, query))

    override fun clearLogs() {
        ctrl().clearLogs()
    }

    override fun exportDiagnosticBundle(diagText: String): String =
        ctrl().exportDiagnosticBundleJSON(diagText)
}
