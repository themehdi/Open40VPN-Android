// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.nio.CharBuffer

/** Single-owner transfer from a completed browser session to the native worker. */
internal class IkeRequest(
    val host: String,
    val uid: String,
    token: CharArray,
    val peer: String = host,
    val localId: String = "",
    val proposals: ProposalProfile = ProposalProfile.AES256_SHA256,
    val options: ProfileOptions = ProfileOptions()
) : AutoCloseable {
    companion object {
        // Restrict group names to literal identifiers, excluding strongSwan selectors.
        fun validLocalId(id: String) = id.isEmpty() ||
            (id != "0.0.0.0" && id.matches(Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")))
    }

    init { require(validLocalId(localId)) }

    private var password: ByteArray? = encode(token)
    private var key: ByteArray? = null

    @Synchronized fun configure(psk: CharArray) {
        check(password != null && key == null)
        require(psk.isNotEmpty() && psk.size <= 4096 && '\u0000' !in psk)
        val bytes = encode(psk)
        if (bytes.size > 4096) {
            bytes.fill(0)
            error("Key too long")
        }
        key = bytes
    }

    @Synchronized fun consume(send: (ByteArray, ByteArray) -> Boolean): Boolean {
        try {
            return send(checkNotNull(password), checkNotNull(key))
        } finally {
            close()
        }
    }

    @Synchronized override fun close() {
        password?.fill(0)
        key?.fill(0)
        password = null
        key = null
    }

    private fun encode(chars: CharArray): ByteArray {
        val buffer = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(chars))
        return try {
            ByteArray(buffer.remaining()).also { buffer.get(it) }
        } finally {
            buffer.clear()
            while (buffer.hasRemaining()) buffer.put(0)
        }
    }
}


// Use only the verified direct HTTPS endpoint or the original configured host.
// Never adopt the responder's self-reported ID.
internal fun automaticPeer(host: String, directIpv4: String?): String =
    directIpv4?.takeUnless { it.startsWith("127.") || it == "0.0.0.0" } ?: host
