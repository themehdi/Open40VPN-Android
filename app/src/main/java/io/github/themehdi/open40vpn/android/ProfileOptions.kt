// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.DataInputStream
import java.io.DataOutputStream

internal enum class RouteRequirement(val label: String) {
    AUTO("Automatic"), SPLIT("Require split"), FULL("Require full")
}

internal class ProfileOptions(
    val description: String = "",
    val port: Int = 500,
    val ikeLife: Int = 37800,
    val espLife: Int = 9000,
    val dpd: Int = 30,
    val keepAlive: Int = 45,
    val mtu: Int = 1400,
    val fragmentation: Boolean = true,
    val dns: String = "",
    val routing: RouteRequirement = RouteRequirement.AUTO
) {
    init {
        require(description.length <= 256)
        require(port in 1..65535) { "IKE port must be 1–65535." }
        require(ikeLife in 300..604800 && espLife in 300..604800) { "Lifetimes must be 300–604800 seconds." }
        require(dpd == 0 || dpd in 5..3600) { "DPD must be 0 or 5–3600 seconds." }
        require(keepAlive == 0 || keepAlive in 5..3600) { "Keepalive must be 0 or 5–3600 seconds." }
        require(mtu in 1280..1500) { "MTU must be 1280–1500." }
        require(dns.isEmpty() || dns.split(',').let { list ->
            list.size <= 4 && list.all { ip ->
                ip.split('.').let { parts ->
                    parts.size == 4 && parts.all { part ->
                        part.toIntOrNull()?.let { it in 0..255 && it.toString() == part } == true
                    } && parts.first().toInt() in 1..223 && parts.first() != "127"
                }
            }
        }) { "Enter up to four IPv4 DNS addresses separated by commas." }
    }

    fun nativeValues() = intArrayOf(port, ikeLife, espLife, dpd, keepAlive, mtu, if (fragmentation) 1 else 0)

    fun write(out: DataOutputStream) {
        out.writeUTF(description)
        nativeValues().forEach(out::writeInt)
        out.writeUTF(dns)
        out.writeUTF(routing.name)
    }

    companion object {
        fun read(input: DataInputStream) = ProfileOptions(input.readUTF(), input.readInt(),
            input.readInt(), input.readInt(), input.readInt(), input.readInt(), input.readInt(),
            input.readInt() == 1, input.readUTF(), RouteRequirement.valueOf(input.readUTF()))
    }
}

internal fun XmlProfile.sameKeyScope(other: XmlProfile) =
    sslRealm == null && other.sslRealm == null && gateway.host == other.gateway.host && gateway.samlPort == other.gateway.samlPort &&
        localId == other.localId && responder == other.responder && options.port == other.options.port

internal fun XmlProfile.withKey(key: ByteArray?) = XmlProfile(name, gateway, localId, proposals,
    null, responder, key, options, sslRealm, passwordLogin, sealedLogin)

internal fun XmlProfile.withLogin(login: ByteArray?) = XmlProfile(name, gateway, localId, proposals,
    encryptedKey, responder, sealedKey, options, sslRealm, passwordLogin, login)

internal fun XmlProfile.sameLoginScope(other: XmlProfile) =
    passwordLogin && other.passwordLogin && gateway.host == other.gateway.host &&
        gateway.samlPort == other.gateway.samlPort && sslRealm == other.sslRealm
