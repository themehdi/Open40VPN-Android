// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** In-memory only. No import password or plaintext PSK survives the import operation. */
internal class ImportedProfiles private constructor(val batch: XmlBatch) : AutoCloseable {
    private val wrappingKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private class Sealed(val nonce: ByteArray, val ciphertext: ByteArray)
    private val keys = mutableMapOf<XmlProfile, Sealed>()

    companion object {
        fun open(batch: XmlBatch, password: CharArray, progress: (Int) -> Unit = {}): ImportedProfiles {
            val result = ImportedProfiles(batch)
            try {
                batch.profiles.forEachIndexed { index, profile ->
                    progress(index + 1)
                    profile.encryptedKey?.let { envelope ->
                        val plain = XmlKey.unlock(envelope, password)
                        try { result.store(profile, plain) } finally { plain.fill('\u0000') }
                    }
                }
                return result
            } catch (failure: Throwable) {
                result.close()
                throw failure
            } finally {
                password.fill('\u0000')
            }
        }
    }

    private fun store(profile: XmlProfile, plain: CharArray) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrappingKey, "AES"))
        val buffer = Charsets.UTF_8.encode(CharBuffer.wrap(plain))
        try {
            keys[profile] = Sealed(cipher.iv, cipher.doFinal(buffer.array(), buffer.arrayOffset(), buffer.remaining()))
        } finally {
            buffer.array().fill(0)
        }
    }

    fun useKey(profile: XmlProfile, consume: (CharArray) -> Unit) {
        val sealed = keys.getValue(profile)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrappingKey, "AES"), GCMParameterSpec(128, sealed.nonce))
        val bytes = cipher.doFinal(sealed.ciphertext)
        try {
            val decoded = Charsets.UTF_8.decode(ByteBuffer.wrap(bytes))
            val chars = CharArray(decoded.remaining())
            try {
                decoded.get(chars)
                consume(chars)
            } finally {
                chars.fill('\u0000')
                decoded.clear()
                while (decoded.hasRemaining()) decoded.put('\u0000')
            }
        } finally {
            bytes.fill(0)
        }
    }

    override fun close() {
        wrappingKey.fill(0)
        keys.values.forEach { it.ciphertext.fill(0) }
        keys.clear()
    }
}
