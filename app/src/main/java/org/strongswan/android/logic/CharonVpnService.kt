// SPDX-License-Identifier: GPL-3.0-or-later
package org.strongswan.android.logic

import android.app.*
import io.github.themehdi.open40vpn.android.LoginPrompt
import io.github.themehdi.open40vpn.android.FortiSsl
import io.github.themehdi.open40vpn.android.PortalDenied
import io.github.themehdi.open40vpn.android.SslRequest
import io.github.themehdi.open40vpn.android.TunnelRequest
import android.content.Intent
import io.github.themehdi.open40vpn.android.TunnelPolicy
import io.github.themehdi.open40vpn.android.ProfileOptions
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.mutableStateOf
import io.github.themehdi.open40vpn.android.IkeRequest
import io.github.themehdi.open40vpn.android.MainActivity
import java.net.InetAddress
import java.util.concurrent.Executors

/** JNI names and descriptors match the pinned libandroidbridge. */
class CharonVpnService : VpnService() {
    companion object {
        private const val CHANNEL = "tunnel"
        private const val STOP = "disconnect"
        private val main = Handler(Looper.getMainLooper())
        // Native charon is process-global. Never overlap initialize and deinitialize.
        private val worker = Executors.newSingleThreadExecutor()
        private var pending: TunnelRequest? = null
        private var active: CharonVpnService? = null
        internal val status = mutableStateOf("Not connected")
        internal fun details() = active?.sessionInfo.orEmpty()
        internal val started = mutableStateOf(0L)
        internal fun counters(): Pair<Long, Long>? {
            val service = active ?: return null
            if (!service.established || service.stopping) return null
            service.ssl?.let { return it.counters() }
            return service.tunnelBytes(true) to service.tunnelBytes(false)
        }
        internal val prompt = mutableStateOf<LoginPrompt?>(null)
        internal val busy = mutableStateOf(false)

        @JvmStatic fun getAndroidVersion() = android.os.Build.VERSION.RELEASE
        @JvmStatic fun getDeviceString() = "Android"

        internal fun connect(context: android.content.Context, request: TunnelRequest) {
            if (busy.value) return request.close()
            pending = request
            busy.value = true
            status.value = "Starting VPN…"
            try {
                context.startForegroundService(Intent(context, CharonVpnService::class.java))
                main.postDelayed({
                    if (pending === request) disconnect()
                }, 10000)
            } catch (_: RuntimeException) {
                disconnect()
                status.value = "VPN service unavailable"
            }
        }

        internal fun disconnect() {
            pending?.close()
            pending = null
            val service = active
            if (service != null) service.finish("Disconnected")
            else {
                busy.value = false
                status.value = "Disconnected"
            }
        }
    }

    private external fun initializeCharon(builder: BuilderAdapter, log: String,
        dir: String, byod: Boolean, ipv6: Boolean): Boolean
    private external fun initiate(host: String, peer: String, uid: String, localId: String,
        ike: String?, esp: String?, options: IntArray,
        token: ByteArray, psk: ByteArray): Boolean
    private external fun tunnelBytes(receive: Boolean): Long
    private external fun deinitializeCharon()

    private var ssl: FortiSsl? = null
    private var initialized = false // worker only
    @Volatile private var stopping = false
    @Volatile private var tunReady = false
    @Volatile private var protectedSocket = false
    @Volatile private var protectionFailed = false
    @Volatile private var sessionInfo = ""
    @Volatile private var routeStatus = ""
    private var established = false
    private var expectedIpv4 = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            disconnect()
            stopSelf()
            return START_NOT_STICKY
        }
        if (active != null) return START_NOT_STICKY
        val request = pending
        pending = null
        if (request == null) {
            stopSelf()
            return START_NOT_STICKY
        }
        active = this
        expectedIpv4 = request is IkeRequest && request.peer.all { it in '0'..'9' || it == '.' }
        try {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW))
            status.value = "Authenticating gateway…"
            startForeground(5, notification())
        } catch (_: RuntimeException) {
            request.close()
            finish("Foreground service unavailable")
            return START_NOT_STICKY
        }
        if (request is SslRequest) {
            val tunnel = FortiSsl(this, { waiting ->
                main.post {
                    if (active === this && !stopping && !established) {
                        status.value = if (waiting) "Waiting for FortiToken approval…" else "Establishing SSL VPN…"
                    }
                }
            }) login@{ otp ->
                if (!otp && request.savedProfile != null) {
                    return@login io.github.themehdi.open40vpn.android.ProfileStore(this).catalog.openLogin(request.savedProfile)
                }
                val challenge = LoginPrompt(request.gateway, otp)
                main.post {
                    if (active === this && !stopping) prompt.value = challenge
                    else challenge.result.cancel(false)
                }
                try {
                    challenge.result.get()
                } finally {
                    main.post { if (prompt.value === challenge) prompt.value = null }
                }
            }
            ssl = tunnel
            status.value = "Establishing SSL VPN…"
            main.postDelayed({
                if (active === this && !established) finish("SSL VPN setup timed out")
            }, if (request.directRealm == null) 60000L else 180000L)
            worker.execute {
                try {
                    request.use {
                        tunnel.run(it) { summary, details ->
                            main.post {
                                if (active === this && !stopping) {
                                    sessionInfo = details
                                    established = true
                                    started.value = android.os.SystemClock.elapsedRealtime()
                                    status.value = "SSL VPN • PPP established\n$summary"
                                    try { startForeground(5, notification()) }
                                    catch (_: RuntimeException) { finish("VPN notification unavailable") }
                                }
                            }
                        }
                    }
                } catch (_: java.util.concurrent.CancellationException) {
                    main.post { finish("Sign-in cancelled") }
                } catch (_: PortalDenied) {
                    main.post { finish("SSL VPN tunnel denied. Check tunnel mode, realm and portal permissions.") }
                } catch (_: javax.net.ssl.SSLException) {
                    main.post { finish("SSL VPN TLS failed. Check gateway and certificate.") }
                } catch (_: Exception) {
                    main.post { finish(tunnel.stage) }
                } finally {
                    tunnel.close()
                    main.post { finish(tunnel.stage) }
                }
            }
            return START_NOT_STICKY
        }
        check(request is IkeRequest)
        main.postDelayed({
            if (active === this && !established) finish("IKE connection timed out")
        }, 60000)
        worker.execute {
            request.use {
                if (stopping) return@execute
                try {
                    System.loadLibrary("androidbridge")
                    initialized = initializeCharon(BuilderAdapter(request.host, request.options), "/dev/null", filesDir.path, false, false)
                    if (initialized && !stopping && protectedSocket && !protectionFailed && request.consume { token, key ->
                            initiate(request.host, request.peer, request.uid, request.localId,
                                request.proposals.ike, request.proposals.esp, request.options.nativeValues(), token, key)
                        }) return@execute
                } catch (_: LinkageError) {
                    // Unsupported ABI or missing native dependency.
                } catch (_: Exception) {
                    // Only report fixed status messages to the UI.
                }
                updateStatus(8)
            }
        }
        return START_NOT_STICKY
    }

    private fun notification(): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1,
            Intent(this, CharonVpnService::class.java).setAction(STOP), flags)
        return Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(io.github.themehdi.open40vpn.android.R.string.app_name)).setContentText(status.value)
            .setContentIntent(open).setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build()).build()
    }

    fun protectTransport(fd: Int): Boolean {
        val ok = !stopping && runCatching { protect(fd) }.getOrDefault(false)
        if (ok) protectedSocket = true else {
            protectionFailed = true
            updateStatus(8)
        }
        return ok
    }

    fun updateStatus(code: Int) {
        main.post {
            if (active !== this || stopping) return@post
            // Native CHILD_UP follows COND_AUTHENTICATED and successful TUN setup.
            if (code == 1 && tunReady && !protectionFailed) {
                if (!established) started.value = android.os.SystemClock.elapsedRealtime()
                established = true
                status.value = "IKE and CHILD_SA established • verify traffic\n$routeStatus"
                try {
                    startForeground(5, notification())
                } catch (_: RuntimeException) {
                    finish("VPN notification unavailable")
                }
            } else finish(when (code) {
                8 -> routeStatus.ifEmpty { "VPN setup failed" }
                2 -> "Tunnel closed"
                3 -> "IKE setup stopped before an EAP exchange was observed."
                15 -> "IKE authentication rejected before EAP. Check gateway policy and Local ID."
                16 -> "Setup stopped at the EAP identity request."
                17 -> "Setup stopped after the EAP identity response."
                18 -> "Setup stopped at the EAP-MSCHAPv2 request."
                19 -> "Setup stopped after the EAP-MSCHAPv2 response."
                20 -> "Client declined the requested EAP method. Check gateway EAP settings."
                21 -> "Gateway sent EAP Failure."
                22 -> "EAP Success received. Final IKE or tunnel setup failed."
                23 -> "IKE authentication rejected after EAP began."
                24 -> "Setup stopped at another EAP method request."
                4 -> "Gateway authentication failed. Verify the PSK and the gateway authentication method."
                10 -> "Gateway ID mismatch. Confirm the FortiGate responder ID with your administrator."
                11 -> "Phase 1 proposal mismatch. Check IKE encryption, integrity and DH."
                13 -> if (expectedIpv4)
                    "Gateway ID mismatch. The responder claimed a different IPv4 address. Verify the configured ID with your administrator."
                else "Gateway ID mismatch. Expected a hostname but received an IPv4 ID. Ask your administrator for the verified responder ID."
                14 -> "Gateway ID mismatch. The peer claimed a hostname. Confirm the responder hostname with your administrator."
                12 -> "Phase 2 proposal mismatch. Check ESP encryption, integrity and PFS."
                5 -> "Gateway lookup failed"
                6 -> "IKE_SA_INIT timed out before Local ID was sent. Check the gateway and UDP 500."
                9 -> "IKE timed out after initial negotiation. Check Local ID, gateway policy and UDP 4500."
                else -> "VPN setup failed"
            })
        }
    }

    private fun finish(reason: String) {
        if (active !== this || stopping) return
        stopping = true
        prompt.value?.result?.cancel(false)
        prompt.value = null
        ssl?.close()
        started.value = 0L
        status.value = "Disconnecting…"
        worker.execute {
            if (initialized) deinitializeCharon()
            main.post {
                if (active === this) {
                    active = null
                    busy.value = false
                    status.value = reason
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    override fun onRevoke() { main.post { finish("VPN permission revoked") } }
    override fun onDestroy() {
        if (active === this) finish("VPN stopped")
        super.onDestroy()
    }

    fun getTrustedCertificates(): Array<ByteArray> {
        val store = java.security.KeyStore.getInstance("AndroidCAStore")
        store.load(null)
        return store.aliases().asSequence().filter { it.startsWith("system:") }
            .mapNotNull { store.getCertificate(it)?.encoded }.toList().toTypedArray()
    }

    inner class BuilderAdapter internal constructor(private val endpoint: String, private val options: ProfileOptions) {
        private val addresses = mutableListOf<String>()
        private val routes = mutableSetOf<String>()
        private val dns = mutableSetOf<String>()
        private var mtuValue = 0
        private val builder = Builder().setSession(getString(io.github.themehdi.open40vpn.android.R.string.app_name))
        private val plan = TunnelPolicy()
        private var invalid = false

        private fun applyChange(change: () -> Unit): Boolean {
            if (invalid || stopping || tunReady) return false
            try { change() } catch (_: Exception) { invalid = true }
            return !invalid
        }

        fun addAddress(ip: String, prefix: Int) = applyChange {
            addresses += "$ip/$prefix"
            builder.addAddress(ip, prefix)
            plan.address(InetAddress.getByName(ip))
        }
        fun addRoute(ip: String, prefix: Int) = applyChange {
            routes += "$ip/$prefix"
            builder.addRoute(ip, prefix)
            plan.route(InetAddress.getByName(ip), prefix)
        }
        fun addDnsServer(ip: String) = if (options.dns.isEmpty()) installDns(ip) else true

        private fun installDns(ip: String) = applyChange {
            dns += ip
            builder.addDnsServer(ip)
            plan.dns(InetAddress.getByName(ip))
        }
        fun setMtu(mtu: Int) = applyChange { mtuValue = mtu; builder.setMtu(mtu) }

        // Refuse an implicit fallback to the physical network's DNS.
        fun establish(): Int {
            if (stopping || protectionFailed || tunReady) return -1
            if (options.dns.isNotEmpty()) options.dns.split(',').forEach { installDns(it) }
            if (!plan.matches(options.routing)) {
                routeStatus = "Gateway routes do not match the selected routing requirement."
                return -1
            }
            if (invalid || !plan.ready()) {
                routeStatus = "VPN addresses, routes or DNS are missing or incompatible."
                return -1
            }
            return try {
                val fd = builder.establish()?.detachFd() ?: return -1
                sessionInfo = buildString {
                    appendLine("IKE endpoint   $endpoint:${options.port}")
                    appendLine("Tunnel IP   ${addresses.joinToString()}")
                    appendLine("VPN DNS   ${dns.joinToString()}")
                    appendLine("MTU   $mtuValue")
                    appendLine("Routes   ${routes.size}")
                    append(routes.joinToString("\n"))
                }
                routeStatus = plan.summary()
                tunReady = true
                fd
            } catch (_: RuntimeException) { -1 }
        }

        fun establishNoDns() = -1 // require a fresh login after tunnel loss
    }
}
