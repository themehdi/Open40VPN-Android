// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import java.net.URI
import java.util.Locale

/** Bare ASCII hostname/IPv4 and HTTPS SAML port, not a URL. */
class GatewayProfile private constructor(val host: String, val samlPort: Int) {
    companion object {
        const val DEFAULT_SAML_PORT = 1001

        fun parse(gateway: String, port: String): GatewayProfile {
            val host = gateway.trim().lowercase(Locale.ROOT)
            require(host.length in 1..253 &&
                host.split('.').all { label ->
                    label.length in 1..63 &&
                        label.first().isAsciiLetterOrDigit() &&
                        label.last().isAsciiLetterOrDigit() &&
                        label.all { it.isAsciiLetterOrDigit() || it == '-' }
                }
            ) { "Enter a hostname or IPv4 address without a URL or port." }
            val numeric = host.all { it in '0'..'9' || it == '.' }
            if (numeric) {
                val parts = host.split('.')
                require(parts.size == 4 && parts.all {
                    it.length in 1..3 && (it.length == 1 || it[0] != '0') &&
                        (it.toIntOrNull() ?: -1) in 0..255
                }) { "Enter a valid IPv4 address." }
            }
            require(URI("https://$host").host == host) { "Enter a valid hostname or IPv4 address." }
            val cleanedPort = port.trim()
            require(cleanedPort.length in 1..5 && cleanedPort.all { it in '0'..'9' }) {
                "SAML port must be between 1 and 65535."
            }
            val number = cleanedPort.toInt()
            require(number in 1..65535) { "SAML port must be between 1 and 65535." }
            return GatewayProfile(host, number)
        }

        private fun Char.isAsciiLetterOrDigit() = this in 'a'..'z' || this in '0'..'9'
    }

    override fun toString() = "GatewayProfile([redacted])"
}
