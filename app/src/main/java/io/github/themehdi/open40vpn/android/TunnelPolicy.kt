// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.math.BigInteger
import java.net.InetAddress

/** Android 9 compatible check of the addresses, selectors and resolvers from IKE. */
internal class TunnelPolicy {
    private val families = mutableSetOf<Int>()
    private val routes = mutableListOf<Pair<ByteArray, Int>>()
    private val resolvers = mutableListOf<ByteArray>()

    fun address(ip: InetAddress) {
        require(!ip.isAnyLocalAddress && !ip.isLoopbackAddress && !ip.isMulticastAddress)
        families += ip.address.size
    }

    fun route(ip: InetAddress, prefix: Int) {
        require(prefix in 0..ip.address.size * 8)
        routes += ip.address to prefix
    }

    fun dns(ip: InetAddress) {
        require(!ip.isAnyLocalAddress && !ip.isLoopbackAddress && !ip.isMulticastAddress)
        resolvers += ip.address
    }

    // Merge CIDR ranges per family. A default can arrive as two /1s.
    // Duplicates, overlap and extra DNS host routes must not inflate coverage.
    private fun modes() = routes.groupBy { it.first.size }.toSortedMap()
        .map { (size, entries) ->
            val width = size * 8
            val ranges = entries.map { (network, prefix) ->
                val bits = width - prefix
                val start = BigInteger(1, network).shiftRight(bits).shiftLeft(bits)
                start to start.add(BigInteger.ONE.shiftLeft(bits))
            }.sortedBy { it.first }
            var end = BigInteger.ZERO
            for ((start, limit) in ranges) {
                if (start > end) break
                end = end.max(limit)
            }
            val mode = if (end == BigInteger.ONE.shiftLeft(width)) "Full" else "Split"
            val family = if (size == 4) "IPv4" else "IPv6"
            family to mode
        }

    fun matches(required: RouteRequirement): Boolean = when (required) {
        RouteRequirement.AUTO -> true
        RouteRequirement.FULL -> modes().let { it.isNotEmpty() && it.all { mode -> mode.second == "Full" } }
        RouteRequirement.SPLIT -> modes().let { it.isNotEmpty() && it.all { mode -> mode.second == "Split" } }
    }

    fun routingMode(): String = modes().let { modes ->
            if (modes.size == 1) modes.single().second + " tunnel (" + modes.single().first + ")"
            else modes.joinToString(" • ") { (family, mode) -> "$family $mode" }
        }

    fun summary() = "${routingMode()} • ${resolvers.size} VPN DNS server(s)"

    fun ready(): Boolean = routes.isNotEmpty() && resolvers.isNotEmpty() &&
        routes.all { (network, _) -> network.size in families } &&
        families.all { family -> routes.any { it.first.size == family } } &&
        resolvers.all(::covers)

    internal fun covers(server: ByteArray): Boolean =
            routes.any { (network, bits) ->
                server.size == network.size && (0 until bits).all { bit ->
                    val index = bit / 8
                    val mask = 0x80 ushr (bit % 8)
                    (server[index].toInt() xor network[index].toInt()) and mask == 0
                }
            }
}
