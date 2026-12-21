// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.*
import java.net.*
import java.util.concurrent.*

/** Local DNS destinations are only installed in this TUN, never on a listening socket. */
internal fun TunnelPolicy.splitDns(servers: Collection<InetAddress>, local: InetAddress): Map<InetAddress, InetAddress> {
    // Keep mixed/private resolver sets together inside the authenticated tunnel.
    if (servers.isEmpty() || !matches(RouteRequirement.SPLIT) || servers.any {
            val a = it.address[0].toInt() and 255
            val b = it.address[1].toInt() and 255
            it !is Inet4Address || it.isSiteLocalAddress || it.isLinkLocalAddress || it.isLoopbackAddress ||
                a == 0 || a >= 224 || (a == 100 && b in 64..127) || (a == 198 && b in 18..19) ||
                it == local || covers(it.address)
        }) return emptyMap()
    val aliases = (1..254).asSequence().map {
        InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, it.toByte()))
    }.filter { it != local && it !in servers && !covers(it.address) }.take(servers.size).toList()
    return if (aliases.size == servers.size) aliases.zip(servers).toMap() else emptyMap()
}

private fun ByteArray.u16(i: Int) = ((this[i].toInt() and 255) shl 8) or (this[i+1].toInt() and 255)
private fun ByteArray.put16(i: Int, n: Int) {
    this[i] = (n ushr 8).toByte()
    this[i+1] = n.toByte()
}
private fun ByteArray.checksum(start: Int, end: Int, initial: Int = 0): Int {
    var sum = initial
    for (i in start until end step 2) sum += if (i+1 < end) u16(i) else (this[i].toInt() and 255) shl 8
    while (sum > 65535) sum = (sum and 65535) + (sum ushr 16)
    return sum xor 65535
}

internal class SplitDns(
    private val aliases: Map<InetAddress, InetAddress>,
    private val local: InetAddress, private val mtu: Int,
    private val protectUdp: (DatagramSocket) -> Boolean,
    private val protectTcp: (Socket) -> Boolean,
    private val write: (ByteArray) -> Unit,
    private val port: Int = 53
) : AutoCloseable {
    private val workers = ThreadPoolExecutor(6, 6, 10, TimeUnit.SECONDS,
        ArrayBlockingQueue(32), ThreadPoolExecutor.DiscardPolicy())
    private val sockets = ConcurrentHashMap.newKeySet<Closeable>()
    @Volatile private var closed = false

    // Never forward packets to a synthetic destination over PPP.
    fun consume(packet: ByteArray, n: Int): Boolean {
        if (aliases.isEmpty() || n < 20) return false
        val server = aliases[InetAddress.getByAddress(packet.copyOfRange(16,20))] ?: return false
        if (closed || n < 40 || packet[0].toInt() != 0x45 || packet.u16(2) != n ||
            packet.u16(6) and 0x3fff != 0 || packet[9].toInt() != 17 ||
            packet.u16(22) != 53 || packet.u16(24) != n-20 ||
            !packet.copyOfRange(12,16).contentEquals(local.address) || packet.u16(30) and 0x8000 != 0) return true
        val query = packet.copyOfRange(28,n)
        val clientPort = packet.u16(20)
        val alias = packet.copyOfRange(16,20)
        workers.execute {
            try {
                val target = InetSocketAddress(server, port)
                val answer = lookup(target, query)
                if (!closed && answer.size in 12..65507 && answer.u16(0) == query.u16(0) &&
                    answer.u16(2) and 0x8000 != 0) reply(alias, clientPort, answer)
            } catch (_: IOException) { /* Android retries using the advertised resolver set. */ }
              catch (_: SecurityException) { /* Never retry on an unprotected socket. */ }
        }
        return true
    }

    private fun <T: Closeable, R> tracked(socket: T, block: (T) -> R): R = socket.use {
        sockets.add(it)
        try {
            if (closed) throw InterruptedIOException()
            block(it)
        } finally { sockets.remove(it) }
    }

    private fun lookup(target: InetSocketAddress, query: ByteArray): ByteArray {
        val response = tracked(DatagramSocket()) { udp ->
            if (!protectUdp(udp)) throw IOException()
            udp.soTimeout = 3000
            udp.connect(target)
            udp.send(DatagramPacket(query, query.size))
            val packet = DatagramPacket(ByteArray(65535), 65535)
            udp.receive(packet)
            packet.data.copyOf(packet.length)
        }
        if (response.size < 12 || response.u16(0) != query.u16(0) || response.u16(2) and 0x8200 != 0x8200)
            return response
        return tracked(Socket(Proxy.NO_PROXY)) { tcp ->
            tcp.bind(InetSocketAddress(0))
            if (!protectTcp(tcp)) throw IOException()
            tcp.soTimeout = 3000
            tcp.connect(target, 3000)
            DataOutputStream(tcp.getOutputStream()).apply { writeShort(query.size); write(query); flush() }
            val input = DataInputStream(tcp.getInputStream())
            ByteArray(input.readUnsignedShort()).also { input.readFully(it) }
        }
    }

    private val ids = java.util.concurrent.atomic.AtomicInteger()
    private fun reply(alias: ByteArray, clientPort: Int, answer: ByteArray) {
        val udp = ByteArray(answer.size + 8)
        udp.put16(0, 53)
        udp.put16(2, clientPort)
        udp.put16(4, udp.size)
        answer.copyInto(udp, 8)
        val addresses = alias + local.address
        val pseudo = addresses.u16(0) + addresses.u16(2) + addresses.u16(4) + addresses.u16(6) + 17 + udp.size
        val sum = udp.checksum(0, udp.size, pseudo)
        udp.put16(6, if (sum == 0) 65535 else sum)
        val id = ids.incrementAndGet()
        val chunk = (mtu-20) and -8
        for (offset in udp.indices step chunk) {
            val end = minOf(offset + chunk, udp.size)
            val ip = ByteArray(20 + end - offset)
            ip[0] = 0x45
            ip.put16(2, ip.size)
            ip.put16(4, id)
            ip.put16(6, offset/8 + if (end < udp.size) 0x2000 else 0)
            ip[8] = 64
            ip[9] = 17
            addresses.copyInto(ip, 12)
            ip.put16(10, ip.checksum(0, 20))
            udp.copyInto(ip, 20, offset, end)
            synchronized(this) { if (!closed) write(ip) }
        }
    }

    @Synchronized override fun close() {
        closed = true
        workers.shutdownNow()
        sockets.forEach { runCatching { it.close() } }
    }
}
