// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import java.net.Inet6Address
import java.net.InetAddress

// The current native IKE transport uses IPv4. Keep the TLS hostname and
// certificate checks intact. Never choose a responder ID from an IKE reply.
internal class MobileGateway(private val prefix96: InetAddress?) {
    fun translatedPeer(address: InetAddress): String? {
        if (address !is Inet6Address || address.scopeId != 0 ||
            address.isLoopbackAddress || address.isLinkLocalAddress ||
            address.isAnyLocalAddress || address.isMulticastAddress) return null
        val bytes = address.address
        val prefix = prefix96?.address ?: wellKnown
        if (prefix.size != 16 || prefix.all { it == 0.toByte() } ||
            !(0 until 12).all { bytes[it] == prefix[it] }) return null
        val v4 = InetAddress.getByAddress(bytes.copyOfRange(12, 16))
        return v4.takeUnless {
            it.isLoopbackAddress || it.isAnyLocalAddress || it.isLinkLocalAddress ||
                it.isMulticastAddress || (bytes[12].toInt() and 255) !in 1..223
        }?.hostAddress
    }

    companion object {
        // RFC 6052 well-known NAT64 prefix 64:ff9b::/96.
        private val wellKnown = byteArrayOf(0, 0x64, -1, -101) + ByteArray(12)

        fun current(context: Context): MobileGateway? = try {
            val manager = context.getSystemService(ConnectivityManager::class.java)
            val network = manager?.activeNetwork
            val caps = network?.let { manager.getNetworkCapabilities(it) }
            if (network != null && caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                val prefix = if (Build.VERSION.SDK_INT >= 30)
                    manager.getLinkProperties(network)?.nat64Prefix?.takeIf { it.prefixLength == 96 }?.address
                else null
                MobileGateway(prefix)
            } else null
        } catch (_: SecurityException) {
            null
        }
    }
}
