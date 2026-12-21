// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Independently seal each key so loading the authenticated list never opens a PSK. */
internal class ProfileCatalog(private val deviceKey: SecretKey) {
    private fun encrypt(data: ByteArray, domain: String): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deviceKey)
        cipher.updateAAD(domain.toByteArray())
        require(cipher.iv.size == 12)
        return cipher.iv + cipher.doFinal(data)
    }

    private fun decrypt(data: ByteArray, domain: String): ByteArray {
        require(data.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, deviceKey, GCMParameterSpec(128, data, 0, 12))
        cipher.updateAAD(domain.toByteArray())
        return cipher.doFinal(data, 12, data.size - 12)
    }

    fun protect(profile: XmlProfile, key: CharArray? = null): XmlProfile {
        require(profile.encryptedKey == null || key != null)
        val sealed = key?.let {
            require(it.isNotEmpty() && it.size <= 4096 && '\u0000' !in it)
            val buffer = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(it))
            try {
                require(buffer.remaining() <= 4096)
                val bytes = ByteArray(buffer.remaining())
                try {
                    buffer.get(bytes)
                    encrypt(bytes, "open40vpn.psk.v1")
                } finally { bytes.fill(0) }
            } finally { buffer.array().fill(0) }
        }
        return XmlProfile(profile.name, profile.gateway, profile.localId, profile.proposals,
            null, profile.responder, sealed, profile.options, profile.sslRealm, profile.passwordLogin)
    }

    fun useKey(item: XmlProfile, consume: (CharArray) -> Unit) {
        val bytes = decrypt(checkNotNull(item.sealedKey), "open40vpn.psk.v1")
        try {
            val decoded = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes))
            val chars = CharArray(decoded.remaining())
            try {
                decoded.get(chars)
                consume(chars)
            } finally {
                chars.fill('\u0000')
                decoded.array().fill('\u0000')
            }
        } finally { bytes.fill(0) }
    }

    private fun loginDomain(item: XmlProfile): String {
        require(item.passwordLogin)
        return "open40vpn.ssl.login.v1|${item.gateway.host}|${item.gateway.samlPort}|${item.sslRealm}"
    }

    fun protectLogin(item: XmlProfile, user: String, password: CharArray): XmlProfile {
        require(user.isNotBlank() && user.length <= 253 && user.none { it.isISOControl() })
        require(password.size in 1..4096)
        val name = user.toByteArray()
        val encoded = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(password))
        val data = ByteBuffer.allocate(4 + name.size + encoded.remaining())
        try {
            data.putInt(name.size).put(name).put(encoded)
            return item.withLogin(encrypt(data.array(), loginDomain(item)))
        } finally {
            data.array().fill(0)
            encoded.array().fill(0)
            name.fill(0)
        }
    }

    // The portal clears the returned array immediately after building the login form.
    fun openLogin(item: XmlProfile): Pair<String, CharArray> {
        val data = decrypt(checkNotNull(item.sealedLogin), loginDomain(item))
        try {
            val input = ByteBuffer.wrap(data)
            val length = input.int
            require(length in 1 until input.remaining())
            val user = String(data, 4, length, Charsets.UTF_8)
            input.position(4 + length)
            val decoded = Charsets.UTF_8.newDecoder().decode(input)
            try {
                val password = CharArray(decoded.remaining())
                decoded.get(password)
                return user to password
            } finally { decoded.array().fill('\u0000') }
        } finally { data.fill(0) }
    }

    fun encode(items: List<XmlProfile>, xmlCount: Int): ByteArray {
        require(items.size in 1..1000 && xmlCount in 0..items.size)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            val extended = items.any { it.sslRealm != null }
            val modes = items.any { it.passwordLogin }
            val logins = items.any { it.sealedLogin != null }
            out.writeInt(if (logins) -5 else if (modes) -4 else if (extended) -3 else -2)
            out.writeInt(items.size)
            out.writeInt(xmlCount)
            for (item in items) {
                require(item.encryptedKey == null)
                out.writeUTF(item.name)
                out.writeUTF(item.gateway.host)
                out.writeInt(item.gateway.samlPort)
                out.writeUTF(item.localId)
                out.writeUTF(item.responder)
                out.writeBoolean(item.proposals.inputs.isNotEmpty())
                item.proposals.inputs.forEach(out::writeUTF)
                out.writeInt(item.sealedKey?.size ?: 0)
                item.sealedKey?.let { out.write(it) }
                item.options.write(out)
                if (extended) {
                    out.writeBoolean(item.sslRealm != null)
                    item.sslRealm?.let(out::writeUTF)
                    if (modes) out.writeBoolean(item.passwordLogin)
                    if (logins) {
                        out.writeInt(item.sealedLogin?.size ?: 0)
                        item.sealedLogin?.let { out.write(it) }
                    }
                }
            }
        }
        return encrypt(bytes.toByteArray(), "open40vpn.profiles.v1")
    }

    fun decode(value: ByteArray): Pair<List<XmlProfile>, Int> {
        val bytes = decrypt(value, "open40vpn.profiles.v1")
        try {
            DataInputStream(bytes.inputStream()).use { input ->
                val header = input.readInt()
                val size = (if (header in -6..-2) input.readInt() else header).also { require(it in 1..1000) }
                val count = input.readInt().also { require(it in 0..size) }
                val items = List(size) {
                    val name = input.readUTF()
                    val gateway = GatewayProfile.parse(input.readUTF(), input.readInt().toString())
                    val local = input.readUTF().also { require(IkeRequest.validLocalId(it)) }
                    val responder = input.readUTF()
                    if (responder.isNotBlank()) require(GatewayProfile.parse(responder, "500").host != "0.0.0.0")
                    val proposal = if (input.readBoolean()) ProposalProfile.create(
                        input.readUTF(), input.readUTF(), input.readUTF(), input.readUTF().ifEmpty { null }
                    ) else ProposalProfile.AUTOMATIC
                    val length = input.readInt().also { require(it == 0 || it in 29..4124) }
                    val sealed = if (length == 0) null else ByteArray(length).also { input.readFully(it) }
                    val options = if (header in -6..-2) ProfileOptions.read(input) else ProfileOptions()
                    val realm = if (header in -6..-3 && input.readBoolean()) input.readUTF() else null
                    val direct = header in -6..-4 && input.readBoolean()
                    val n = if (header in -6..-5) input.readInt() else 0
                    require(n == 0 || n in 29..8192)
                    val login = if (n == 0) null else ByteArray(n).also { input.readFully(it) }
                    if (header == -6) input.readBoolean() // Discard alpha24 device DNS override.
                    XmlProfile(name, gateway, local, proposal, null, responder, sealed, options, realm, direct, login)
                }
                require(input.read() == -1)
                return items to count
            }
        } finally { bytes.fill(0) }
    }
}
