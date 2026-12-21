// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.*
import java.net.*
import java.util.concurrent.atomic.AtomicLong
import javax.net.SocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread
import okhttp3.OkHttpClient

internal class FortiSsl(private val service: VpnService, waiting: (Boolean) -> Unit, private val prompt: (Boolean) -> Pair<String, CharArray>) : AutoCloseable {
    @Volatile private var stopped = false
    @Volatile private var transport: Socket? = null
    @Volatile var stage = "SSL VPN sign-in failed"
        private set
    private val rx = AtomicLong()
    private val tx = AtomicLong()
    fun counters() = rx.get() to tx.get()

    private fun protectedSocket(): Socket {
        check(!stopped)
        val socket = Socket(Proxy.NO_PROXY)
        try {
            // Ensure Android has allocated a descriptor before protect(), still before connect().
            socket.bind(InetSocketAddress(0))
            if (!service.protect(socket)) {
                stage = "SSL VPN socket protection failed"
                throw IOException()
            }
            return socket
        } catch (e: Exception) {
            socket.close()
            throw e
        }
    }

    private val sockets = object : SocketFactory() {
        override fun createSocket() = protectedSocket()
        override fun createSocket(host: String, port: Int): Socket = throw IOException()
        override fun createSocket(ip: InetAddress, port: Int): Socket = throw IOException()
        override fun createSocket(host: String, port: Int, local: InetAddress, p: Int): Socket = throw IOException()
        override fun createSocket(ip: InetAddress, port: Int, local: InetAddress, p: Int): Socket = throw IOException()
    }

    private val portal = FortiPortal(OkHttpClient.Builder().socketFactory(sockets).build(), waiting)

    fun run(request: SslRequest, up: (String, String) -> Unit) {
        val g = request.gateway
        try {
            val config = portal.allocate(request, prompt) { stage = it }
            stage = "SSL VPN tunnel TLS connection failed"
            val raw = protectedSocket()
            transport = raw
            raw.use {
                check(!stopped)
                raw.connect(InetSocketAddress(portal.endpoint, g.samlPort), 10000)
                raw.soTimeout = 15000
                raw.keepAlive = true
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (factory.createSocket(raw, g.host, g.samlPort, true) as SSLSocket).use { tls ->
                    tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    tls.enabledProtocols = tls.supportedProtocols.filter { it in setOf("TLSv1.2", "TLSv1.3") }.toTypedArray()
                    tls.startHandshake()
                    check(javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify(g.host, tls.session))
                    val out = DataOutputStream(tls.outputStream.buffered())
                    out.writeBytes("GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: sslvpn\r\nCookie: ${portal.takeCookie()}\r\n\r\n")
                    out.flush()
                    stage = "SSL VPN PPP negotiation failed"
                    val frames = FortiFrames(DataInputStream(tls.inputStream.buffered()), out)
                    val ppp = FortiPpp(frames::send)
                    ppp.start()
                    while (!stopped && !ppp.ready) ppp.accept(frames.read())
                    check(!stopped)
                    stage = "SSL VPN address, routes or DNS unavailable"
                    check(config.assigned == ppp.ip)
                    val dns = config.dns.ifEmpty { ppp.dns.toSet() }
                    val policy = TunnelPolicy()
                    val builder = service.Builder().setSession("Open40VPN").setMtu(ppp.mtu)
                    policy.address(ppp.ip)
                    builder.addAddress(ppp.ip, 32)
                    for ((ip, prefix) in config.routes) policy.route(ip, prefix)
                    val aliases = policy.splitDns(dns, ppp.ip)
                    val actualRoutes = config.routes.size
                    for (ip in aliases.keys.ifEmpty { dns }) {
                        policy.dns(ip)
                        builder.addDnsServer(ip)
                        if (config.routes.none { it.second == 0 } && config.routes.add(ip to 32)) {
                            policy.route(ip, 32)
                        }
                    }
                    for ((ip, prefix) in config.routes) {
                        builder.addRoute(ip, prefix)
                    }
                    check(policy.ready() && !stopped)
                    tls.soTimeout = 0
                    checkNotNull(builder.establish()).use { tun ->
                        check(!stopped)
                        stage = "SSL VPN connection closed"
                        val dnsText = "FortiGate DNS   " + dns.joinToString { it.hostAddress.orEmpty() } +
                            if (aliases.isEmpty()) " (tunnel)" else " (direct)"
                        val summary = policy.summary() + if (aliases.isEmpty()) "" else " • Direct DNS"
                        val details = "Tunnel IP   ${ppp.ip.hostAddress}/32\n" + dnsText +
                            "\nMTU   ${ppp.mtu}\nRoutes   $actualRoutes\n" +
                            config.routes.take(actualRoutes).joinToString("\n") { "${it.first.hostAddress}/${it.second}" }
                        SplitDns(aliases, ppp.ip, ppp.mtu, service::protect, service::protect, { packet ->
                            try { Os.write(tun.fileDescriptor, packet, 0, packet.size) }
                            catch (_: android.system.ErrnoException) { /* TUN closed or busy */ }
                        }).use { relay ->
                            pump(tun, frames, ppp, relay) { up(summary, details) }
                        }
                    }
                }
            }
        } finally {
            close()
            portal.close()
        }
    }

    private fun pump(tun: ParcelFileDescriptor, frames: FortiFrames, ppp: FortiPpp, relay: SplitDns, up: () -> Unit) {
        val fd = tun.fileDescriptor
        val writer = thread(name = "SSL VPN outbound") {
            try {
                val buffer = ByteArray(1500)
                val poll = StructPollfd().also { it.fd = fd; it.events = OsConstants.POLLIN.toShort() }
                while (!stopped) {
                    if (Os.poll(arrayOf(poll), 300) == 0) continue
                    val n = Os.read(fd, buffer, 0, buffer.size)
                    check(n > 0)
                    if (relay.consume(buffer, n)) continue
                    frames.send(byteArrayOf(0, 0x21) + buffer.copyOf(n))
                    tx.addAndGet(n.toLong())
                }
            } catch (_: Exception) { close() }
        }
        try {
            up()
            while (!stopped) {
                val packet = ppp.accept(frames.read())
                check(ppp.ready)
                if (packet != null) {
                    check(Os.write(fd, packet, 0, packet.size) == packet.size)
                    rx.addAndGet(packet.size.toLong())
                }
            }
        } finally {
            close()
            writer.join(1000)
        }
    }

    override fun close() {
        stopped = true
        portal.cancel()
        runCatching { transport?.close() }
    }
}
