// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.nio.ByteBuffer
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/** Compatible with Open40VPN Linux profiles/xml_psk.py. Run off the UI thread. */
internal object XmlKey {
    const val PREFIX = "ENC40:v2:password:"

    fun unlock(envelope: String, password: CharArray): CharArray {
        require(envelope.startsWith(PREFIX) && envelope.length <= 6000)
        require(password.size in 1..1024)
        val data = Base64.getUrlDecoder().decode(envelope.substring(PREFIX.length))
        require(data.size in 45..4140)
        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(data.copyOfRange(0, 16)).withIterations(3)
            .withParallelism(4).withMemoryAsKB(65536).build()
        val key = ByteArray(32)
        try {
            val generator = Argon2BytesGenerator()
            generator.init(parameters)
            generator.generateBytes(password, key)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, data, 16, 12))
            cipher.updateAAD(PREFIX.toByteArray())
            val plain = cipher.doFinal(data, 28, data.size - 28)
            try {
                val chars = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(plain))
                try {
                    require(chars.isNotEmpty() && chars.none { it.code < 32 || it.code == 127 })
                    return CharArray(chars.remaining()).also { chars.get(it) }
                } finally {
                    chars.clear()
                    while (chars.hasRemaining()) chars.put('\u0000')
                }
            } finally {
                plain.fill(0)
            }
        } finally {
            key.fill(0)
            parameters.clear()
        }
    }
}
