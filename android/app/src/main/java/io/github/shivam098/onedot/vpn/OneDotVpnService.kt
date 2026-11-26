package io.github.shivam098.onedot.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ProxyInfo
import android.os.ParcelFileDescriptor
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import io.github.shivam098.onedot.MainActivity
import io.github.shivam098.onedot.net.BypassMode
import io.github.shivam098.onedot.net.CloudflareClient
import io.github.shivam098.onedot.net.FamilyMode
import io.github.shivam098.onedot.net.Ipv4UdpPacketCodec
import io.github.shivam098.onedot.net.WarpAccount
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.StringReader
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

data class VpnRuntimeState(
    val connected: Boolean = false,
    val connecting: Boolean = false,
    val mode: BypassMode = BypassMode.WARP,
    val family: FamilyMode = FamilyMode.OFF,
    val localProxyAddr: String = "",
    val warpEndpoint: String = "",
    val lastError: String = ""
)

class OneDotVpnService : GoBackend.VpnService() {

    companion object {
        const val ACTION_CONNECT = "io.github.shivam098.onedot.CONNECT"
        const val ACTION_DISCONNECT = "io.github.shivam098.onedot.DISCONNECT"
        const val EXTRA_MODE = "mode"
        const val EXTRA_FAMILY = "family"
        private const val CHANNEL_ID = "onedot_vpn"
        private const val NOTIF_ID = 1111
        private const val PREFS_NAME = "onedot_prefs"
        private const val KEY_WARP_JSON = "warp_account_json"

        private val _state = MutableStateFlow(VpnRuntimeState())
        val state: StateFlow<VpnRuntimeState> = _state
    }

    private val workerPool = Executors.newCachedThreadPool()
    private val tunRunning = AtomicBoolean(false)
    private var tunInterface: ParcelFileDescriptor? = null
    private var localProxy: LocalDpiHttpProxy? = null
    private var goBackend: GoBackend? = null

    private val wgTunnel = object : Tunnel {
        override fun getName(): String = "onedot0"
        override fun onStateChange(newState: Tunnel.State) {
            if (newState == Tunnel.State.DOWN && _state.value.mode == BypassMode.WARP && !_state.value.connecting) {
                _state.value = _state.value.copy(connected = false)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                workerPool.execute { stopAll() }
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val mode = BypassMode.fromId(intent.getStringExtra(EXTRA_MODE))
                val family = FamilyMode.fromId(intent.getStringExtra(EXTRA_FAMILY))
                startForeground(NOTIF_ID, buildNotification("Connecting (${mode.badge})..."))
                workerPool.execute { startTunnel(mode, family) }
                return START_STICKY
            }
        }
        return super.onStartCommand(intent, flags, startId)
    }

    private fun startTunnel(mode: BypassMode, family: FamilyMode) {
        stopActiveEnginesOnly()
        _state.value = VpnRuntimeState(
            connected = false,
            connecting = true,
            mode = mode,
            family = family
        )

        try {
            when (mode) {
                BypassMode.WARP -> startWarpWireGuard(family)
                BypassMode.DPI -> startTunDohAndLocalProxy(family, fragmentTls = true, mode = mode)
                BypassMode.DOH -> startTunDohAndLocalProxy(family, fragmentTls = false, mode = mode)
            }
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            mgr.notify(NOTIF_ID, buildNotification("Protected via ${mode.title}"))
        } catch (e: Exception) {
            _state.value = VpnRuntimeState(
                connected = false,
                connecting = false,
                mode = mode,
                family = family,
                lastError = e.message ?: "Failed to start tunnel"
            )
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun startWarpWireGuard(family: FamilyMode) {
        val account = loadOrRegisterWarpAccount()
        val backend = goBackend ?: GoBackend(applicationContext).also { goBackend = it }

        var lastErr: Exception? = null
        for (port in account.candidatePorts) {
            try {
                val confText = account.renderWireGuardConf(family, portOverride = port)
                val wgConfig = Config.parse(BufferedReader(StringReader(confText)))
                backend.setState(wgTunnel, Tunnel.State.UP, wgConfig)
                _state.value = VpnRuntimeState(
                    connected = true,
                    connecting = false,
                    mode = BypassMode.WARP,
                    family = family,
                    warpEndpoint = "${account.endpointIpv4}:$port"
                )
                return
            } catch (e: Exception) {
                lastErr = e
            }
        }
        throw lastErr ?: IllegalStateException("Unable to bring up WARP WireGuard interface")
    }

    private fun startTunDohAndLocalProxy(family: FamilyMode, fragmentTls: Boolean, mode: BypassMode) {
        var proxyAddr = ""
        val builder = Builder()
            .setSession("OneDot ${mode.badge}")
            .setMtu(1500)
            .addAddress("10.215.173.1", 30)
            .addDnsServer("10.215.173.2")
            .addRoute("10.215.173.2", 32)

        if (fragmentTls) {
            val proxy = LocalDpiHttpProxy(
                family = family,
                fragmentTls = true,
                protector = { sock -> protect(sock) }
            )
            val port = proxy.start()
            localProxy = proxy
            proxyAddr = "127.0.0.1:$port"
            builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port))
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("VPN permission not granted by Android")
        tunInterface = pfd
        tunRunning.set(true)

        workerPool.execute { runTunDnsLoop(pfd, family) }

        _state.value = VpnRuntimeState(
            connected = true,
            connecting = false,
            mode = mode,
            family = family,
            localProxyAddr = proxyAddr
        )
    }

    private fun runTunDnsLoop(pfd: ParcelFileDescriptor, family: FamilyMode) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32_767)

        while (tunRunning.get()) {
            try {
                val n = input.read(buffer)
                if (n <= 0) continue
                val parsed = Ipv4UdpPacketCodec.parseUdpPacket(buffer, n) ?: continue
                if (parsed.dstPort != 53) continue

                workerPool.execute {
                    try {
                        val dnsReply = CloudflareClient.exchangeDnsWire(
                            wireQuery = parsed.payload,
                            family = family,
                            protector = { sock -> protect(sock) }
                        )
                        val responsePacket = Ipv4UdpPacketCodec.buildUdpResponse(
                            srcIp = parsed.dstIp,
                            dstIp = parsed.srcIp,
                            srcPort = parsed.dstPort,
                            dstPort = parsed.srcPort,
                            payload = dnsReply
                        )
                        synchronized(output) {
                            output.write(responsePacket)
                            output.flush()
                        }
                    } catch (_: Exception) {
                    }
                }
            } catch (_: Exception) {
                break
            }
        }
    }

    private fun stopActiveEnginesOnly() {
        tunRunning.set(false)
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null

        localProxy?.stop()
        localProxy = null

        try {
            goBackend?.setState(wgTunnel, Tunnel.State.DOWN, null)
        } catch (_: Exception) {
        }
    }

    private fun stopAll() {
        stopActiveEnginesOnly()
        _state.value = _state.value.copy(
            connected = false,
            connecting = false,
            localProxyAddr = "",
            warpEndpoint = ""
        )
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopActiveEnginesOnly()
        super.onDestroy()
    }

    private fun loadOrRegisterWarpAccount(): WarpAccount {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val cached = prefs.getString(KEY_WARP_JSON, null)
        if (!cached.isNullOrBlank()) {
            try {
                val obj = JSONObject(cached)
                val portsArr = obj.optJSONArray("ports")
                val ports = mutableListOf<Int>()
                if (portsArr != null) {
                    for (i in 0 until portsArr.length()) ports.add(portsArr.getInt(i))
                }
                if (ports.isEmpty()) ports.addAll(listOf(2408, 500, 4500, 1701))
                return WarpAccount(
                    deviceId = obj.getString("deviceId"),
                    accessToken = obj.getString("accessToken"),
                    privateKey = obj.getString("privateKey"),
                    publicKey = obj.getString("publicKey"),
                    addressV4 = obj.getString("addressV4"),
                    addressV6 = obj.optString("addressV6", ""),
                    peerPublicKey = obj.getString("peerPublicKey"),
                    endpointIpv4 = obj.getString("endpointIpv4"),
                    candidatePorts = ports
                )
            } catch (_: Exception) {
            }
        }

        val fresh = CloudflareClient.registerWarpAccount()
        val json = JSONObject().apply {
            put("deviceId", fresh.deviceId)
            put("accessToken", fresh.accessToken)
            put("privateKey", fresh.privateKey)
            put("publicKey", fresh.publicKey)
            put("addressV4", fresh.addressV4)
            put("addressV6", fresh.addressV6)
            put("peerPublicKey", fresh.peerPublicKey)
            put("endpointIpv4", fresh.endpointIpv4)
            put("ports", JSONArray(fresh.candidatePorts))
        }
        prefs.edit().putString(KEY_WARP_JSON, json.toString()).apply()
        return fresh
    }

    private fun buildNotification(text: String): Notification {
        val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
            mgr.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "OneDot Protection", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("1.1.1.1 OneDot")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }
}
