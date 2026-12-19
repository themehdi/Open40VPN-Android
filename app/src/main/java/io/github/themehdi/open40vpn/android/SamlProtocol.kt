// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TimeWizard007 (upstream).
// Copyright (C) 2026 Mehdi and Open40VPN contributors (modifications).
// Adapted from Open40VPN Linux IPsec SAML protocol helpers. See NOTICE.
package io.github.themehdi.open40vpn.android

import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom

/** A protocol error contains no gateway URL, UID, token, or username. */
internal class SamlProtocolException(message: String) : IllegalArgumentException(message)

internal object SamlProtocol {
    private val uidPattern = Regex("[0-9a-fA-F]{32}")
    private val startQueryPattern = Regex("[0-9a-fA-F]{16}")
    private val location = Regex(
        """window\.location\s*=\s*(["'])([^"'<>\s]+)\1""",
        RegexOption.IGNORE_CASE
    )
    private const val MAX_HTML_SIZE = 256 * 1024
    private const val MAX_CALLBACK_SIZE = 4096

    fun newUid(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        val hex = "0123456789abcdef"
        return buildString(32) {
            for (b in bytes) {
                val value = b.toInt() and 0xff
                append(hex[value ushr 4])
                append(hex[value and 0x0f])
            }
        }.also { bytes.fill(0) }
    }

    fun bootstrapRequest(profile: GatewayProfile, uid: String, callbackPort: Int): BootstrapRequest {
        check(uidPattern.matches(uid), "Invalid SAML identity.")
        check(callbackPort in 1..65535, "Invalid loopback callback port.")
        return BootstrapRequest(
            URI("https://${profile.host}:${profile.samlPort}/saml_login?"),
            "UID=$uid&REDIRECT_PORT=$callbackPort"
        )
    }

    fun parseStartUrl(html: String, profile: GatewayProfile): SamlStart {
        check(html.length in 1..MAX_HTML_SIZE, "Invalid SAML response size.")
        val candidates = location.findAll(html).take(2).toList()
        check(candidates.size == 1, "Expected one SAML start URL.")
        val raw = candidates.single().groupValues[2]
        val uri = parseUri(raw, "Invalid SAML start URL.")
        check(
            uri.scheme.equals("https", ignoreCase = true) &&
                !uri.isOpaque && uri.rawUserInfo == null && uri.rawFragment == null &&
                uri.host.equals(profile.host, ignoreCase = true) &&
                uri.port == profile.samlPort && uri.rawPath == "/saml" &&
                startQueryPattern.matches(uri.rawQuery.orEmpty()),
            "SAML start URL does not match the configured gateway."
        )
        return SamlStart(uri)
    }

    /** Only parses syntax; a callback is NOT proof of authenticated identity. */
    fun parseCallbackTarget(target: String): SamlCredentials {
        check(target.length in 1..MAX_CALLBACK_SIZE, "Invalid callback size.")
        val uri = parseUri(target, "Invalid callback target.")
        check(target.startsWith("/?") && !uri.isAbsolute && uri.rawAuthority == null && uri.rawFragment == null &&
            uri.rawPath == "/", "Unexpected callback path.")
        val query = uri.rawQuery ?: throw SamlProtocolException("Missing callback fields.")
        val fields = mutableMapOf<String, String>()
        for (field in query.split('&')) {
            val separator = field.indexOf('=')
            check(separator > 0, "Invalid callback field.")
            val key = decode(field.substring(0, separator))
            val value = decode(field.substring(separator + 1))
            check(key == "tokenid" || key == "username", "Unexpected callback field.")
            check(!fields.containsKey(key), "Duplicate callback field.")
            fields[key] = value
        }
        val token = fields["tokenid"].orEmpty()
        check(uidPattern.matches(token), "Invalid callback token.")
        val username = fields["username"].orEmpty()
        check(username.length <= 256 && username.none { Character.isISOControl(it) },
            "Invalid callback username.")
        return SamlCredentials(token, username)
    }

    private fun parseUri(value: String, message: String): URI = try {
        URI(value)
    } catch (_: java.net.URISyntaxException) {
        throw SamlProtocolException(message)
    }

    // application/x-www-form-urlencoded decoding, with strict UTF-8. Avoid
    // URLDecoder's silent replacement of malformed UTF-8.
    private fun decode(value: String): String {
        val bytes = ByteArray(value.length)
        var pointer = 0
        var written = 0
        try {
            while (pointer < value.length) {
                val c = value[pointer++]
                bytes[written++] = when {
                    c == '+' -> 32.toByte()
                    c == '%' -> {
                        check(pointer + 1 < value.length, "Invalid callback encoding.")
                        val high = value[pointer++].digitToIntOrNull(16)
                        val low = value[pointer++].digitToIntOrNull(16)
                        check(high != null && low != null, "Invalid callback encoding.")
                        ((high!! shl 4) or low!!).toByte()
                    }
                    c.code in 0x21..0x7e -> c.code.toByte()
                    else -> throw SamlProtocolException("Invalid callback encoding.")
                }
            }
            return Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, 0, written)).toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw SamlProtocolException("Invalid callback encoding.")
        } finally {
            bytes.fill(0)
        }
    }

    private fun check(condition: Boolean, message: String) {
        if (!condition) throw SamlProtocolException(message)
    }
}

internal class BootstrapRequest(val url: URI, val formBody: String) {
    val contentType = "application/x-www-form-urlencoded"
    override fun toString() = "BootstrapRequest([redacted])"
}

internal class SamlStart(val url: URI) {
    override fun toString() = "SamlStart([redacted])"
}

/** In-memory only; clear drops references, not guaranteed physical erasure. */
internal class SamlCredentials(token: String, username: String) : AutoCloseable {
    var token: String = token
        private set
    var username: String = username
        private set

    override fun close() {
        token = ""
        username = ""
    }

    override fun toString() = "SamlCredentials([redacted])"
}
