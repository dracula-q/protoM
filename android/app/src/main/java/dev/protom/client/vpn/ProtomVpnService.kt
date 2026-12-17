package dev.protom.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.protom.client.MainActivity
import dev.protom.client.R
import dev.protom.client.crypto.KeystoreSecretBridge
import dev.protom.client.state.Formatters
import dev.protom.client.state.LifecycleEventUi
import dev.protom.client.state.MobileJsonParser
import dev.protom.client.state.SessionState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import mobile.Controller
import mobile.EventListener
import mobile.Mobile
import mobile.PlatformBridge
import java.io.File
import java.net.Inet4Address
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Android VpnService owning the Android TUN interface, socket protection,
 * physical-network DNS resolution, foreground notification, and network-change
 * monitoring for protoM.
 *
 * Go (`mobile.Controller`) owns the session state machine, gVisor netstack,
 * and protocol transport.
 */
class ProtomVpnService : VpnService() {

    inner class LocalBinder : Binder() {
        fun service(): ProtomVpnService = this@ProtomVpnService
    }

    private val binder = LocalBinder()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val controllerLock = Any()
    private var controller: Controller? = null
    private var secretBridge: KeystoreSecretBridge? = null

    private val activePhysicalNetwork = AtomicReference<Network?>(null)
    private val callbackRegistered = AtomicBoolean(false)
    private val stopping = AtomicBoolean(false)

    private var notifTickerJob: Job? = null
    private var connectivityManager: ConnectivityManager? = null

    private val _events = MutableSharedFlow<LifecycleEventUi>(extraBufferCapacity = 32)
    val events: SharedFlow<LifecycleEventUi> = _events.asSharedFlow()

    private val _startErrors = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val startErrors: SharedFlow<String> = _startErrors.asSharedFlow()

    private val platformBridge = object : PlatformBridge {
        override fun protectFD(fd: Int): Boolean {
            return protect(fd)
        }

        override fun resolveHost(host: String?): String {
            if (host.isNullOrBlank()) return ""
            val cm = connectivityManager
            val candidates = ArrayList<Network>()
            activePhysicalNetwork.get()?.let { candidates.add(it) }
            if (cm != null && candidates.isEmpty()) {
                val active = cm.activeNetwork
                if (active != null) {
                    val caps = cm.getNetworkCapabilities(active)
                    if (caps != null &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    ) {
                        candidates.add(active)
                    }
                }
            }
            for (net in candidates) {
                val addrs = runCatching { net.getAllByName(host) }.getOrNull() ?: continue
                if (addrs.isNotEmpty()) {
                    // Prefer IPv4 first, then IPv6, comma-separated.
                    val ordered = addrs.sortedByDescending { it is Inet4Address }
                    return ordered.mapNotNull { it.hostAddress }.joinToString(",")
                }
            }
            return ""
        }
    }

    private val eventListener = EventListener { eventJSON ->
        if (eventJSON.isNullOrEmpty()) return@EventListener
        val parsed = MobileJsonParser.parseEvent(eventJSON) ?: return@EventListener
        _events.tryEmit(parsed)
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val prev = activePhysicalNetwork.getAndSet(network)
            updateUnderlyingNetwork(network)
            if (prev != null && prev != network) {
                controller?.notifyNetworkChanged()
            }
        }

        override fun onLost(network: Network) {
            if (activePhysicalNetwork.compareAndSet(network, null)) {
                controller?.notifyNetworkChanged()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        ensureNotificationChannel()
        ensureController()
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (intent?.action == SERVICE_INTERFACE) {
            return super.onBind(intent)
        }
        return binder
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSession(userRequested = true)
            }
            ACTION_START -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID)
                if (!profileId.isNullOrBlank()) {
                    startVpnSession(profileId)
                }
            }
        }
        // Explicitly forbid Android from auto-restarting after stop or revoke.
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        super.onRevoke()
        stopSession(userRequested = true)
    }

    override fun onDestroy() {
        notifTickerJob?.cancel()
        notifTickerJob = null
        unregisterPhysicalNetworkCallback()
        synchronized(controllerLock) {
            runCatching { controller?.stop() }
            runCatching { controller?.close() }
            controller = null
            secretBridge?.clearMemory()
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        serviceScope.cancel()
        super.onDestroy()
    }

    fun getController(): Controller = ensureController()

    fun retrySecureStorage(): Boolean {
        synchronized(controllerLock) {
            val ctrl = ensureController()
            val freshBridge = KeystoreSecretBridge(File(filesDir, "secrets"))
            if (!freshBridge.persistent()) {
                return false
            }
            return runCatching {
                ctrl.rebindSecrets(freshBridge)
                secretBridge = freshBridge
                true
            }.getOrDefault(false)
        }
    }

    fun startVpnSession(profileId: String) {
        serviceScope.launch {
            stopping.set(false)
            val ctrl = ensureController()

            startForegroundWithNotification(
                title = "protoM · Connecting…",
                text = "TX 0 B · RX 0 B",
            )
            registerPhysicalNetworkCallback()

            val result = runCatching {
                TunFdOwnership.handoffAndStart(
                    establish = {
                        val pfd = buildVpnInterface()
                        pfd?.let { ParcelTunDescriptor(it) }
                    },
                    startWithDetachedFd = { fd ->
                        ctrl.startVPN(
                            profileId,
                            fd,
                            DEFAULT_MTU,
                            TUN_IPV4_CIDR,
                            TUN_DNS_ADDR,
                            IPV6_POLICY_BLOCK,
                        )
                    },
                )
            }

            result.fold(
                onSuccess = { handoff ->
                    when (handoff) {
                        TunHandoffResult.EstablishNull -> {
                            _startErrors.tryEmit("VPN establish returned null")
                            stopSession(userRequested = false)
                        }
                        is TunHandoffResult.Started -> {
                            startNotificationTicker()
                        }
                    }
                },
                onFailure = { err ->
                    _startErrors.tryEmit(Formatters.sanitizeText(err.message ?: "Failed to start VPN"))
                    stopSession(userRequested = false)
                },
            )
        }
    }

    fun stopSession(userRequested: Boolean) {
        if (!stopping.compareAndSet(false, true)) {
            return
        }
        notifTickerJob?.cancel()
        notifTickerJob = null
        unregisterPhysicalNetworkCallback()

        serviceScope.launch {
            runCatching { controller?.stop() }
            ServiceCompat.stopForeground(this@ProtomVpnService, ServiceCompat.STOP_FOREGROUND_REMOVE)
            if (userRequested) {
                stopSelf()
            }
            stopping.set(false)
        }
    }

    private fun ensureController(): Controller {
        synchronized(controllerLock) {
            controller?.let { return it }
            val bridge = KeystoreSecretBridge(File(filesDir, "secrets"))
            secretBridge = bridge
            val dataDir = File(filesDir, "profiles").apply { mkdirs() }.absolutePath
            val created = Mobile.newController(dataDir, bridge, platformBridge, eventListener)
            controller = created
            return created
        }
    }

    private fun buildVpnInterface(): android.os.ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("protoM")
            .setMtu(DEFAULT_MTU)
            .addAddress(TUN_IPV4_ADDR, TUN_IPV4_PREFIX)
            .addRoute("0.0.0.0", 0)
            // Capture IPv6 into TUN so gVisor netstack blocks it cleanly (zero silent IPv6 leak).
            .addRoute("::", 0)
            .addDnsServer(TUN_DNS_ADDR)

        runCatching { builder.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        activePhysicalNetwork.get()?.let { net ->
            builder.setUnderlyingNetworks(arrayOf(net))
        }
        return builder.establish()
    }

    private fun registerPhysicalNetworkCallback() {
        val cm = connectivityManager ?: return
        if (!callbackRegistered.compareAndSet(false, true)) return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(req, networkCallback)
        }.onFailure {
            callbackRegistered.set(false)
        }
    }

    private fun unregisterPhysicalNetworkCallback() {
        val cm = connectivityManager ?: return
        if (!callbackRegistered.compareAndSet(true, false)) return
        runCatching { cm.unregisterNetworkCallback(networkCallback) }
        activePhysicalNetwork.set(null)
    }

    private fun updateUnderlyingNetwork(network: Network) {
        runCatching { setUnderlyingNetworks(arrayOf(network)) }
    }

    private fun startNotificationTicker() {
        notifTickerJob?.cancel()
        notifTickerJob = serviceScope.launch {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return@launch
            while (isActive) {
                val snapJson = runCatching { controller?.snapshotJSON() }.getOrNull()
                if (snapJson != null) {
                    val snap = MobileJsonParser.parseSnapshot(snapJson)
                    if (snap.state == SessionState.IDLE || snap.state == SessionState.FAILED) {
                        break
                    }
                    val title = when (snap.state) {
                        SessionState.RUNNING -> "protoM · Connected"
                        SessionState.STARTING -> "protoM · Connecting…"
                        SessionState.STOPPING -> "protoM · Disconnecting…"
                        else -> "protoM"
                    }
                    // Never include hostnames, keys, or links in notification text.
                    val tx = Formatters.formatBytesInline(snap.counters.payloadTxBytes)
                    val rx = Formatters.formatBytesInline(snap.counters.payloadRxBytes)
                    nm.notify(NOTIFICATION_ID, buildNotification(title, "TX $tx · RX $rx"))
                }
                delay(1_000L)
            }
        }
    }

    private fun startForegroundWithNotification(title: String, text: String) {
        val notification = buildNotification(title, text)
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, serviceType)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, ProtomVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_protom)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setColor(0xFF0A0A0A.toInt())
            .setContentIntent(contentPi)
            .addAction(0, "Disconnect", stopPi)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val existing = nm.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_channel_description)
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        nm.createNotificationChannel(channel)
    }

    companion object {
        const val ACTION_START = "dev.protom.client.action.START_VPN"
        const val ACTION_STOP = "dev.protom.client.action.STOP_VPN"
        const val EXTRA_PROFILE_ID = "profile_id"

        const val CHANNEL_ID = "protom_vpn"
        const val NOTIFICATION_ID = 1001

        const val DEFAULT_MTU = 1500
        const val TUN_IPV4_ADDR = "198.18.0.1"
        const val TUN_IPV4_PREFIX = 30
        const val TUN_IPV4_CIDR = "198.18.0.1/30"
        const val TUN_DNS_ADDR = "198.18.0.2"
        const val IPV6_POLICY_BLOCK = "block"
    }
}
