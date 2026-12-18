package dev.protom.client

import android.Manifest
import android.app.Activity
import android.app.LocaleManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.LocaleList
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewModelScope
import dev.protom.client.state.ActiveSheet
import dev.protom.client.state.BootPreferences
import dev.protom.client.state.ClientStateController
import dev.protom.client.state.Formatters
import dev.protom.client.state.InstalledAppInfo
import dev.protom.client.state.LocaleHelper
import dev.protom.client.state.MobileControllerGateway
import dev.protom.client.state.SettingsTab
import dev.protom.client.state.SettingsUi
import dev.protom.client.state.ToastStrings
import dev.protom.client.ui.DiagnosticsSheet
import dev.protom.client.ui.MainScreen
import dev.protom.client.ui.PmSpace
import dev.protom.client.ui.ProfilesSheet
import dev.protom.client.ui.ProtomTheme
import dev.protom.client.ui.SettingsSheet
import dev.protom.client.vpn.ProtomTileService
import dev.protom.client.vpn.ProtomVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

class MainActivityViewModel : ViewModel() {

    interface HostBridge {
        fun currentService(): ProtomVpnService?
        fun startVpn(profileId: String)
        fun stopVpn()
        fun clearClipboard()
        fun applyLanguage(language: String)
        suspend fun loadInstalledApps(): List<InstalledAppInfo>
        fun disengageKillSwitch()
        fun openSystemVpnSettings()
        fun installApk(apkPath: String)
        fun updateDownloadDir(): String
        fun syncBootPreferences(settings: SettingsUi, activeProfileName: String)
        fun isVpnPermissionGranted(): Boolean
        fun copyLogsText(text: String)
        fun shareDiagnosticBundle(bundleJson: String)
        fun toastStrings(): ToastStrings
    }

    @Volatile
    private var host: HostBridge? = null

    private val dynamicToasts = object : ToastStrings {
        private fun cur(): ToastStrings = host?.toastStrings() ?: ToastStrings.Default
        override fun alreadyStarting(): String = cur().alreadyStarting()
        override fun imported(name: String): String = cur().imported(name)
        override fun importedClipboardCleared(name: String): String = cur().importedClipboardCleared(name)
        override fun renameFailed(): String = cur().renameFailed()
        override fun disconnectToDelete(): String = cur().disconnectToDelete()
        override fun profileDeleted(): String = cur().profileDeleted()
        override fun deleteFailed(): String = cur().deleteFailed()
        override fun storageActive(): String = cur().storageActive()
        override fun storageStillUnavailable(): String = cur().storageStillUnavailable()
        override fun subscriptionAdded(): String = cur().subscriptionAdded()
        override fun subscriptionUpdated(): String = cur().subscriptionUpdated()
        override fun subscriptionRemoved(): String = cur().subscriptionRemoved()
        override fun subscriptionUpdateFailed(): String = cur().subscriptionUpdateFailed()
        override fun killSwitchDisengaged(): String = cur().killSwitchDisengaged()
        override fun settingsSaved(): String = cur().settingsSaved()
        override fun splitTunnelSaved(): String = cur().splitTunnelSaved()
        override fun upToDate(): String = cur().upToDate()
        override fun updateDownloaded(): String = cur().updateDownloaded()
        override fun updateCheckFailed(reason: String): String = cur().updateCheckFailed(reason)
        override fun updateDownloadFailed(reason: String): String = cur().updateDownloadFailed(reason)
        override fun logsCopied(): String = cur().logsCopied()
        override fun logsCleared(): String = cur().logsCleared()
        override fun bundleExportFailed(): String = cur().bundleExportFailed()
    }

    private val gateway = MobileControllerGateway(
        controllerProvider = { host?.currentService()?.getController() },
        retryStorageFn = { host?.currentService()?.retrySecureStorage() ?: false },
    )

    val stateController: ClientStateController = ClientStateController(
        gateway = gateway,
        scope = viewModelScope,
        ioDispatcher = Dispatchers.IO,
        onStartVpnRequested = { profileId -> host?.startVpn(profileId) },
        onStopVpnRequested = { host?.stopVpn() },
        onClearClipboard = { host?.clearClipboard() },
        onLanguageChanged = { language -> host?.applyLanguage(language) },
        onLoadInstalledApps = { host?.loadInstalledApps() ?: emptyList() },
        onDisengageKillSwitchVpn = { host?.disengageKillSwitch() },
        onOpenSystemVpnSettings = { host?.openSystemVpnSettings() },
        onInstallApk = { apkPath -> host?.installApk(apkPath) },
        updateDownloadDirProvider = { host?.updateDownloadDir().orEmpty() },
        onSyncBootPreferences = { settings ->
            val activeName = stateController.state.value.activeProfile?.name.orEmpty()
            host?.syncBootPreferences(settings, activeName)
        },
        isVpnPermissionGranted = { host?.isVpnPermissionGranted() ?: false },
        onCopyLogsText = { text -> host?.copyLogsText(text) },
        onShareDiagnosticBundle = { bundleJson -> host?.shareDiagnosticBundle(bundleJson) },
        toastStrings = dynamicToasts,
        abiLabel = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a",
    )

    fun attachHost(bridge: HostBridge) {
        host = bridge
    }

    fun detachHost(bridge: HostBridge) {
        if (host === bridge) {
            host = null
        }
    }

    override fun onCleared() {
        host = null
        stateController.clearSensitiveBuffers()
        super.onCleared()
    }
}

class MainActivity : ComponentActivity() {

    private var vpnService: ProtomVpnService? = null
    private var serviceBound = false
    private var pendingStartProfileId: String? = null
    private var serviceEventsJob: Job? = null
    private var serviceErrorsJob: Job? = null
    private var serviceKillSwitchJob: Job? = null

    private lateinit var viewModel: MainActivityViewModel
    private lateinit var stateController: ClientStateController
    private lateinit var hostBridge: MainActivityViewModel.HostBridge

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val profileId = pendingStartProfileId
        pendingStartProfileId = null
        if (result.resultCode == Activity.RESULT_OK && !profileId.isNullOrBlank()) {
            launchVpnService(profileId)
        } else {
            stateController.onVpnPermissionDenied()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Foreground VPN works regardless; permission simply allows status bar notification. */ }

    private val openProfileFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            importFromDocumentUri(uri)
        }
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val binder = service as? ProtomVpnService.LocalBinder ?: return
            val svc = binder.service()
            vpnService = svc
            serviceBound = true

            serviceEventsJob?.cancel()
            serviceEventsJob = lifecycleScope.launch {
                svc.events.collect { ev ->
                    stateController.onLifecycleEvent(ev)
                }
            }
            serviceErrorsJob?.cancel()
            serviceErrorsJob = lifecycleScope.launch {
                svc.startErrors.collect { err ->
                    stateController.onStartFailure(err)
                }
            }
            serviceKillSwitchJob?.cancel()
            serviceKillSwitchJob = lifecycleScope.launch {
                svc.killSwitchActive.collect { active ->
                    stateController.onKillSwitchStateChanged(active)
                }
            }
            stateController.refreshAll()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceBound = false
            vpnService = null
            serviceEventsJob?.cancel()
            serviceErrorsJob?.cancel()
            serviceKillSwitchJob?.cancel()
        }
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(LocaleHelper.wrapContext(newBase, BootPreferences.getLanguage(newBase)))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)

        val localizedToasts = object : ToastStrings {
            override fun alreadyStarting(): String = getString(R.string.toast_already_starting)
            override fun imported(name: String): String = getString(R.string.toast_imported, name)
            override fun importedClipboardCleared(name: String): String = getString(R.string.toast_imported_clipboard_cleared, name)
            override fun renameFailed(): String = getString(R.string.toast_rename_failed)
            override fun disconnectToDelete(): String = getString(R.string.toast_disconnect_to_delete)
            override fun profileDeleted(): String = getString(R.string.toast_profile_deleted)
            override fun deleteFailed(): String = getString(R.string.toast_delete_failed)
            override fun storageActive(): String = getString(R.string.toast_storage_active)
            override fun storageStillUnavailable(): String = getString(R.string.toast_storage_still_unavailable)
            override fun subscriptionAdded(): String = getString(R.string.toast_subscription_added)
            override fun subscriptionUpdated(): String = getString(R.string.toast_subscription_updated)
            override fun subscriptionRemoved(): String = getString(R.string.toast_subscription_removed)
            override fun subscriptionUpdateFailed(): String = getString(R.string.toast_subscription_update_failed)
            override fun killSwitchDisengaged(): String = getString(R.string.toast_kill_switch_disengaged)
            override fun settingsSaved(): String = getString(R.string.toast_settings_saved)
            override fun splitTunnelSaved(): String = getString(R.string.toast_split_tunnel_saved)
            override fun upToDate(): String = getString(R.string.toast_up_to_date)
            override fun updateDownloaded(): String = getString(R.string.toast_update_downloaded)
            override fun updateCheckFailed(reason: String): String = getString(R.string.update_check_failed, reason)
            override fun updateDownloadFailed(reason: String): String = getString(R.string.update_download_failed, reason)
            override fun logsCopied(): String = getString(R.string.toast_logs_copied)
            override fun logsCleared(): String = getString(R.string.toast_logs_cleared)
            override fun bundleExportFailed(): String = getString(R.string.toast_bundle_export_failed)
        }

        hostBridge = object : MainActivityViewModel.HostBridge {
            override fun currentService(): ProtomVpnService? = this@MainActivity.vpnService
            override fun startVpn(profileId: String) = this@MainActivity.requestVpnStart(profileId)
            override fun stopVpn() = this@MainActivity.stopVpnSession()
            override fun clearClipboard() = this@MainActivity.clearClipboardSafely()
            override fun applyLanguage(language: String) = this@MainActivity.applyAppLanguage(language)
            override suspend fun loadInstalledApps(): List<InstalledAppInfo> = this@MainActivity.queryInstalledApps()
            override fun disengageKillSwitch() = this@MainActivity.disengageKillSwitchVpn()
            override fun openSystemVpnSettings() = this@MainActivity.openSystemVpnSettings()
            override fun installApk(apkPath: String) = this@MainActivity.installDownloadedApk(apkPath)
            override fun updateDownloadDir(): String = this@MainActivity.getUpdateStagingDir().absolutePath
            override fun syncBootPreferences(settings: SettingsUi, activeProfileName: String) {
                BootPreferences.syncFromSettings(this@MainActivity, settings, activeProfileName)
                ProtomTileService.requestRefresh(this@MainActivity)
            }
            override fun isVpnPermissionGranted(): Boolean =
                runCatching { VpnService.prepare(this@MainActivity) == null }.getOrDefault(false)
            override fun copyLogsText(text: String) = this@MainActivity.copySanitizedLogs(text)
            override fun shareDiagnosticBundle(bundleJson: String) = this@MainActivity.shareDiagnosticBundle(bundleJson)
            override fun toastStrings(): ToastStrings = localizedToasts
        }

        viewModel = ViewModelProvider(this)[MainActivityViewModel::class.java]
        viewModel.attachHost(hostBridge)
        stateController = viewModel.stateController
        handlePackageInstallerIntent(intent)

        // 1 Hz telemetry snapshot tick ONLY while foregrounded and session is active.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) {
                while (isActive) {
                    if (vpnService != null && stateController.state.value.isSessionActive) {
                        stateController.refreshSnapshot()
                    }
                    delay(1_000L)
                }
            }
        }

        setContent {
            ProtomTheme {
                val uiState by stateController.state.collectAsState()
                val settingsActions = remember(stateController) {
                    stateController.buildSettingsActions()
                }
                val diagnosticsActions = remember(stateController) {
                    stateController.buildDiagnosticsActions(
                        onCopyReport = { report -> copySanitizedReport(report) },
                    )
                }

                BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                    val gutter = if (maxWidth < 380.dp) PmSpace.s6 else PmSpace.s7

                    MainScreen(
                        uiState = uiState,
                        onConnectKeyClick = { stateController.onConnectKeyPressed() },
                        onOpenSheet = { sheet -> stateController.openSheet(sheet) },
                        onRetryStorage = { stateController.retrySecureStorage() },
                        onDisengageKillSwitch = { stateController.disengageKillSwitch() },
                        onOpenUpdates = { stateController.openSettings(SettingsTab.UPDATES) },
                        onHealthDotLongPress = { summary -> stateController.showToast(summary) },
                    )

                    when (uiState.activeSheet) {
                        ActiveSheet.PROFILES -> {
                            ProfilesSheet(
                                uiState = uiState,
                                gutter = gutter,
                                onDismiss = { stateController.closeSheet() },
                                onSelectProfile = { id -> stateController.selectActiveProfile(id) },
                                onRenameProfile = { id, newName -> stateController.renameProfile(id, newName) },
                                onDeleteProfile = { id -> stateController.deleteProfile(id) },
                                onPasteFromClipboard = { pasteFromClipboard() },
                                onOpenFile = {
                                    openProfileFileLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                                },
                                onClearImport = { stateController.clearImport() },
                                onExternalAckChange = { checked -> stateController.setExternalAckChecked(checked) },
                                onConfirmMemoryOnlyImport = { stateController.confirmMemoryOnlyImport() },
                                onCommitImport = { stateController.commitImport() },
                            )
                        }
                        ActiveSheet.DIAGNOSTICS -> {
                            DiagnosticsSheet(
                                uiState = uiState,
                                gutter = gutter,
                                onDismiss = { stateController.closeSheet() },
                                actions = diagnosticsActions,
                            )
                        }
                        ActiveSheet.SETTINGS -> {
                            SettingsSheet(
                                uiState = uiState,
                                gutter = gutter,
                                onDismiss = { stateController.closeSheet() },
                                actions = settingsActions,
                            )
                        }
                        ActiveSheet.NONE -> Unit
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val bindIntent = Intent(this, ProtomVpnService::class.java)
        bindService(bindIntent, serviceConnection, Context.BIND_AUTO_CREATE)
    }

    override fun onStop() {
        super.onStop()
        if (serviceBound) {
            unbindService(serviceConnection)
            serviceBound = false
        }
        serviceEventsJob?.cancel()
        serviceErrorsJob?.cancel()
        serviceKillSwitchJob?.cancel()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handlePackageInstallerIntent(intent)
    }

    override fun onDestroy() {
        if (::viewModel.isInitialized && ::hostBridge.isInitialized) {
            viewModel.detachHost(hostBridge)
        }
        if (!isChangingConfigurations && ::stateController.isInitialized) {
            stateController.clearSensitiveBuffers()
        }
        super.onDestroy()
    }

    private fun requestVpnStart(profileId: String) {
        maybeRequestNotificationPermission()
        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            pendingStartProfileId = profileId
            vpnConsentLauncher.launch(consentIntent)
        } else {
            launchVpnService(profileId)
        }
    }

    private fun launchVpnService(profileId: String) {
        val intent = Intent(this, ProtomVpnService::class.java).apply {
            action = ProtomVpnService.ACTION_START
            putExtra(ProtomVpnService.EXTRA_PROFILE_ID, profileId)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnSession() {
        val svc = vpnService
        if (svc != null) {
            svc.stopSession(userRequested = true)
        } else {
            val intent = Intent(this, ProtomVpnService::class.java).apply {
                action = ProtomVpnService.ACTION_STOP
            }
            startService(intent)
        }
    }

    private fun disengageKillSwitchVpn() {
        val svc = vpnService
        if (svc != null) {
            svc.disengageKillSwitch()
        } else {
            val intent = Intent(this, ProtomVpnService::class.java).apply {
                action = ProtomVpnService.ACTION_DISENGAGE_KILL_SWITCH
            }
            runCatching { startService(intent) }
        }
    }

    private fun openSystemVpnSettings() {
        val intent = Intent(Settings.ACTION_VPN_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val opened = runCatching {
            startActivity(intent)
            true
        }.getOrDefault(false)
        if (!opened) {
            stateController.showToast(getString(R.string.toast_vpn_settings_unavailable))
        }
    }

    private fun applyAppLanguage(language: String) {
        val normalized = BootPreferences.normalizeLanguageCode(language)
        BootPreferences.setLanguage(this, normalized)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val localeManager = getSystemService(LocaleManager::class.java)
            if (localeManager != null) {
                val targetList = if (normalized == "auto") {
                    LocaleList.getEmptyLocaleList()
                } else {
                    LocaleList.forLanguageTags(normalized)
                }
                localeManager.applicationLocales = targetList
                return
            }
        }
        recreate()
    }

    private suspend fun queryInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val pm = packageManager
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launcherIntent, 0)
        }
        val byPkg = LinkedHashMap<String, InstalledAppInfo>()
        for (ri in resolved) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == packageName || byPkg.containsKey(pkg)) continue
            val label = runCatching { ri.loadLabel(pm)?.toString()?.trim() }
                .getOrNull()
                ?.takeIf { it.isNotEmpty() }
                ?: pkg
            byPkg[pkg] = InstalledAppInfo(packageName = pkg, label = label)
        }
        byPkg.values.sortedBy { it.label.lowercase(Locale.getDefault()) }
    }

    private fun getUpdateStagingDir(): File {
        // Keep verified update APKs strictly inside app-private internal storage
        // rather than shared external storage to prevent cross-app tampering.
        return File(filesDir, "updates").apply { mkdirs() }
    }

    private fun installDownloadedApk(apkPath: String) {
        val apkFile = File(apkPath)
        if (!apkFile.isFile) {
            stateController.showToast(getString(R.string.update_no_apk_asset))
            return
        }
        if (!packageManager.canRequestPackageInstalls()) {
            stateController.showToast(getString(R.string.update_install_permission_needed))
            val permIntent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:$packageName")
            }
            runCatching { startActivity(permIntent) }
            return
        }

        lifecycleScope.launch {
            val started = withContext(Dispatchers.IO) {
                installApkViaPackageInstaller(apkFile)
            }
            if (!started) {
                stateController.showToast(getString(R.string.update_download_failed, "installer unavailable"))
            }
        }
    }

    private fun installApkViaPackageInstaller(apkFile: File): Boolean {
        return runCatching {
            val installer = packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            val sessionId = installer.createSession(params)
            installer.openSession(sessionId).use { session ->
                session.openWrite(apkFile.name, 0L, apkFile.length()).use { out ->
                    apkFile.inputStream().use { input -> input.copyTo(out) }
                    session.fsync(out)
                }
                val callbackIntent = Intent(this, MainActivity::class.java).apply {
                    action = ACTION_INSTALL_RESULT
                    addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                }
                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
                } else {
                    PendingIntent.FLAG_UPDATE_CURRENT
                }
                val pi = PendingIntent.getActivity(this, sessionId, callbackIntent, flags)
                session.commit(pi.intentSender)
            }
            true
        }.getOrDefault(false)
    }

    private fun handlePackageInstallerIntent(intent: Intent?) {
        if (intent?.action != ACTION_INSTALL_RESULT) return
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_INTENT)
                }
                if (confirmIntent != null) {
                    runCatching { startActivity(confirmIntent) }.onFailure {
                        stateController.showToast(getString(R.string.update_download_failed, "installer prompt failed"))
                    }
                }
            }
            PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> Unit
            else -> {
                val rawMsg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                val reason = Formatters.sanitizeText(rawMsg).ifEmpty { "status $status" }
                stateController.showToast(getString(R.string.update_download_failed, reason))
            }
        }
    }

    companion object {
        private const val ACTION_INSTALL_RESULT = "dev.protom.client.action.INSTALL_RESULT"
    }

    private fun maybeRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun pasteFromClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = cm?.primaryClip
        if (clip == null || clip.itemCount == 0) {
            stateController.showToast(getString(R.string.toast_clipboard_empty))
            return
        }
        val text = clip.getItemAt(0).coerceToText(this)?.toString()
        if (text.isNullOrBlank()) {
            stateController.showToast(getString(R.string.toast_clipboard_empty))
            return
        }
        val bytes = text.toByteArray(Charsets.UTF_8)
        stateController.stageImportBytes(bytes, fromClipboard = true)
    }

    private fun clearClipboardSafely() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }

    private fun importFromDocumentUri(uri: Uri) {
        lifecycleScope.launch {
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openInputStream(uri)?.use { stream ->
                        val maxBytes = 1_048_576 // 1 MiB safety cap
                        val out = java.io.ByteArrayOutputStream()
                        val chunk = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val n = stream.read(chunk)
                            if (n <= 0) break
                            total += n
                            if (total > maxBytes) return@use null
                            out.write(chunk, 0, n)
                        }
                        out.toByteArray()
                    }
                }.getOrNull()
            }
            if (bytes == null || bytes.isEmpty()) {
                stateController.showToast(getString(R.string.toast_profile_file_unreadable))
            } else {
                stateController.stageImportBytes(bytes, fromClipboard = false)
            }
        }
    }

    private fun copySanitizedReport(report: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("protoM diagnostics", report))
        stateController.showToast(getString(R.string.toast_report_copied))
    }

    private fun copySanitizedLogs(logsText: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("protoM logs", logsText))
    }

    private fun shareDiagnosticBundle(bundleJson: String) {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_SUBJECT, "protoM diagnostic bundle")
            putExtra(Intent.EXTRA_TEXT, bundleJson)
        }
        val chooser = Intent.createChooser(sendIntent, getString(R.string.diag_export_chooser))
        runCatching { startActivity(chooser) }
    }
}
