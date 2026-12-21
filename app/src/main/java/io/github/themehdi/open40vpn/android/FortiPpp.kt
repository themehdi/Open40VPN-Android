// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.security.SecureRandom

private fun Byte.u() = toInt() and 255
private fun word(n: Int) = byteArrayOf((n ushr 8).toByte(), n.toByte())
private fun ByteArray.wordAt(i: Int) = (get(i).u() shl 8) or get(i + 1).u()
private fun bytes(vararg n: Int) = ByteArray(n.size) { n[it].toByte() }

internal class PortalDenied : java.io.IOException()

// FortiGate SSL framing carries PPP without serial HDLC flags or FCS.
internal class FortiFrames(private val input: DataInputStream, private val output: DataOutputStream) {
    fun read(): ByteArray {
        val total = input.readUnsignedShort()
        if (total == 0x4854 && input.readInt() == 0x54502f31) throw PortalDenied()
        require(total in 8..16390 && input.readUnsignedShort() == 0x5050)
        val size = input.readUnsignedShort()
        require(size + 6 == total)
        return ByteArray(size).also { input.readFully(it) }
    }

    @Synchronized fun send(packet: ByteArray) {
        require(packet.size in 2..16382)
        // RFC 1662 address and control. We do not request header compression.
        val size = packet.size + 2
        output.writeShort(size + 6)
        output.writeShort(0x5050)
        output.writeShort(size)
        output.writeShort(0xff03)
        output.write(packet)
        output.flush()
    }
}

internal class FortiPpp(private val send: (ByteArray) -> Unit) {
    companion object {
        const val LCP = 0xc021
        const val IPCP = 0x8021
    }

    private var next = 0
    private var phase = LCP
    private var localAck = false
    private var remoteAck = false
    private var pending = byteArrayOf()
    private var magic = ByteArray(4).also { SecureRandom().nextBytes(it) }
    private var address = ByteArray(4)
    private val servers = linkedMapOf(129 to ByteArray(4), 131 to ByteArray(4))
    private var attempts = 0
    private var offerMru = true
    var mtu = 1350
        private set
    val ready get() = phase == IPCP && localAck && remoteAck
    val ip get() = InetAddress.getByAddress(address)
    val dns get() = servers.values.map { InetAddress.getByAddress(it) }.filterNot { it.isAnyLocalAddress }

    private fun control(proto: Int, code: Int, id: Int, body: ByteArray) =
        word(proto) + bytes(code, id) + word(body.size + 4) + body

    fun start() = request()

    private fun request() {
        check(++attempts <= 16)
        var body = when {
            phase == IPCP -> bytes(3, 6) + address
            offerMru -> bytes(1, 4) + word(mtu)
            else -> byteArrayOf()
        }
        if (phase == LCP && magic.isNotEmpty()) body += bytes(5, 6) + magic
        if (phase == IPCP) for ((type, ip) in servers) body += bytes(type, 6) + ip
        localAck = false
        pending = control(phase, 1, ++next, body)
        send(pending)
    }

    private fun options(body: ByteArray): List<ByteArray> {
        val result = mutableListOf<ByteArray>()
        var i = 0
        while (i < body.size) {
            require(result.size < 64 && i + 2 <= body.size)
            val length = body[i + 1].u()
            require(length >= 2 && length <= body.size - i)
            result.add(body.copyOfRange(i, i + length))
            i += length
        }
        return result
    }

    // Return only complete IPv4 datagrams after both sides acknowledged IPCP.
    fun accept(frame: ByteArray): ByteArray? {
        val packet = if (frame.wordAt(0) == 0xff03) frame.copyOfRange(2, frame.size) else frame
        val compressed = packet[0].u() and 1 != 0
        val proto = if (compressed) packet[0].u() else packet.wordAt(0)
        if (proto == 0x21) {
            if (!ready) return null
            val ip = packet.copyOfRange(if (compressed) 1 else 2, packet.size)
            require(ip.size in 20..1500 && ip[0].u() ushr 4 == 4 && ip.wordAt(2) == ip.size)
            require((ip[0].u() and 15) * 4 in 20..ip.size)
            return ip
        }
        if (proto != LCP && proto != IPCP) {
            if (phase == IPCP) send(control(LCP, 8, ++next, packet.take(256).toByteArray()))
            return null
        }
        val code = packet[2].u()
        val id = packet[3].u()
        val length = packet.wordAt(4)
        require(length in 4..(packet.size - 2))
        val body = packet.copyOfRange(6, length + 2)
        if (code == 5) {
            send(control(proto, 6, id, byteArrayOf()))
            error("PPP terminated")
        }
        if (proto == LCP && code == 9 && body.size >= 4) {
            send(control(LCP, 10, id, magic.ifEmptyBytes() + body.copyOfRange(4, body.size)))
            return null
        }
        if (proto != phase) {
            check(proto != LCP || code != 1)
            return null
        }
        when (code) {
            1 -> {
                val rejected = options(body).filterNot { opt ->
                    val type = opt[0].u()
                    if (proto == IPCP) type == 3 && opt.size == 6
                    else when (type) {
                        1 -> {
                            require(opt.size == 4 && opt.wordAt(2) >= 576)
                            mtu = minOf(mtu, opt.wordAt(2))
                            true
                        }
                        2, 5 -> opt.size == 6
                        7, 8 -> opt.size == 2
                        else -> false
                    }
                }
                remoteAck = rejected.isEmpty()
                if (remoteAck) send(control(proto, 2, id, body))
                else send(control(proto, 4, id, rejected.fold(byteArrayOf(), ByteArray::plus)))
            }
            2, 3, 4 -> {
                if (id != pending[3].u() || localAck) return null
                if (code == 2) {
                    check(body.contentEquals(pending.copyOfRange(6, pending.size)))
                    if (proto == IPCP) check(!ip.isAnyLocalAddress)
                    localAck = true
                } else {
                    for (opt in options(body)) {
                        val type = opt[0].u()
                        if (proto == LCP) {
                            when (type) {
                                1 -> {
                                    check(opt.size == 4 && opt.wordAt(2) >= 576)
                                    if (code == 4) offerMru = false
                                    mtu = minOf(mtu, opt.wordAt(2))
                                }
                                5 -> if (code == 4) magic = byteArrayOf() else SecureRandom().nextBytes(magic)
                                else -> error("Unsupported LCP option")
                            }
                        } else {
                            require(opt.size == 6)
                            val value = opt.copyOfRange(2, 6)
                            when {
                                type == 3 && code == 3 -> address = value
                                type in servers -> if (code == 4) servers.remove(type) else servers[type] = value
                                else -> error("Unsupported IPCP option")
                            }
                        }
                    }
                    request()
                }
            }
            7, 8 -> error("PPP rejected")
        }
        if (phase == LCP && localAck && remoteAck) {
            phase = IPCP
            remoteAck = false
            request()
        }
        return null
    }

    private fun ByteArray.ifEmptyBytes() = if (isEmpty()) ByteArray(4) else this
}
