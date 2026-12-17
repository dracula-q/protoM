package dev.protom.client

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import dev.protom.client.state.ActiveSheet
import dev.protom.client.state.ClientStateController
import dev.protom.client.state.MobileControllerGateway
import dev.protom.client.ui.DiagnosticsSheet
import dev.protom.client.ui.MainScreen
import dev.protom.client.ui.PmSpace
import dev.protom.client.ui.ProfilesSheet
import dev.protom.client.ui.ProtomTheme
import dev.protom.client.vpn.ProtomVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private var vpnService: ProtomVpnService? = null
    private var serviceBound = false
    private var pendingStartProfileId: String? = null
    private var serviceEventsJob: Job? = null
    private var serviceErrorsJob: Job? = null

    private lateinit var stateController: ClientStateController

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
            stateController.refreshAll()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceBound = false
            vpnService = null
            serviceEventsJob?.cancel()
            serviceErrorsJob?.cancel()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)

        val gateway = MobileControllerGateway(
            controllerProvider = { vpnService?.getController() },
            retryStorageFn = { vpnService?.retrySecureStorage() ?: false },
        )

        val primaryAbi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
        stateController = ClientStateController(
            gateway = gateway,
            scope = lifecycleScope,
            ioDispatcher = Dispatchers.IO,
            onStartVpnRequested = { profileId -> requestVpnStart(profileId) },
            onStopVpnRequested = { stopVpnSession() },
            onClearClipboard = { clearClipboardSafely() },
            abiLabel = primaryAbi,
        )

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

                BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                    val gutter = if (maxWidth < 380.dp) PmSpace.s6 else PmSpace.s7

                    MainScreen(
                        uiState = uiState,
                        onConnectKeyClick = { stateController.onConnectKeyPressed() },
                        onOpenSheet = { sheet -> stateController.openSheet(sheet) },
                        onRetryStorage = { stateController.retrySecureStorage() },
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
                                onSelectServer = { idx -> stateController.selectDiagnoseServer(idx) },
                                onProbeServer = { idx -> stateController.probeServer(idx) },
                                onRunOrCancelDiagnose = { stateController.runOrCancelDiagnose() },
                                onCopyReport = { report -> copySanitizedReport(report) },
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
    }

    override fun onDestroy() {
        if (::stateController.isInitialized) {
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
            stateController.showToast("Clipboard is empty")
            return
        }
        val text = clip.getItemAt(0).coerceToText(this)?.toString()
        if (text.isNullOrBlank()) {
            stateController.showToast("Clipboard is empty")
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
                stateController.showToast("Could not read profile file")
            } else {
                stateController.stageImportBytes(bytes, fromClipboard = false)
            }
        }
    }

    private fun copySanitizedReport(report: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("protoM diagnostics", report))
        stateController.showToast("Report copied")
    }
}
