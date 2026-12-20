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
            null, profile.responder, sealed, profile.options)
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

    fun encode(items: List<XmlProfile>, xmlCount: Int): ByteArray {
        require(items.size in 1..1000 && xmlCount in 0..items.size)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeInt(-2) // Alpha13 started with a positive item count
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
            }
        }
        return encrypt(bytes.toByteArray(), "open40vpn.profiles.v1")
    }

    fun decode(value: ByteArray): Pair<List<XmlProfile>, Int> {
        val bytes = decrypt(value, "open40vpn.profiles.v1")
        try {
            DataInputStream(bytes.inputStream()).use { input ->
                val header = input.readInt()
                val size = (if (header == -2) input.readInt() else header).also { require(it in 1..1000) }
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
                    val options = if (header == -2) ProfileOptions.read(input) else ProfileOptions()
                    XmlProfile(name, gateway, local, proposal, null, responder, sealed, options)
                }
                require(input.read() == -1)
                return items to count
            }
        } finally { bytes.fill(0) }
    }
}
