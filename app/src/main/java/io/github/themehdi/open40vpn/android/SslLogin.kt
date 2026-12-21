// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.URI

internal object SslLogin {
    fun start(profile: XmlProfile): SamlStart {
        require(!profile.passwordLogin)
        val realm = checkNotNull(profile.sslRealm)
        val gateway = profile.gateway
        val suffix = if (realm.isEmpty()) "" else "&realm=$realm"
        return SamlStart(URI("https://${gateway.host}:${gateway.samlPort}/remote/saml/start?redirect=1$suffix"))
    }

    // Preserve percent encoding. Never concatenate unchecked query parameters.
    private val opaque = Regex("""(?:[A-Za-z0-9._~+/=-]|%[0-9a-fA-F]{2})+""")
    fun callback(target: String): SamlCredentials? {
        if (!target.startsWith("/?id=") || target.length > 2053) return null
        val id = target.substring(5)
        if (!opaque.matches(id) || Regex("%(?:0[0ad]|7f)", RegexOption.IGNORE_CASE).containsMatchIn(id)) return null
        return SamlCredentials(id, "")
    }
}

internal sealed interface TunnelRequest : AutoCloseable
internal class SslRequest(val gateway: GatewayProfile, private val id: CharArray, val directRealm: String? = null,
                          val savedProfile: XmlProfile? = null) : TunnelRequest {
    init {
        if (savedProfile != null) require(savedProfile.passwordLogin && savedProfile.gateway == gateway &&
            savedProfile.sslRealm == directRealm && savedProfile.sealedLogin != null)
    }
    private var used = false
    @Synchronized fun take(): String {
        check(!used)
        return try { String(id) } finally { close() }
    }
    @Synchronized override fun close() {
        used = true
        id.fill('\u0000')
    }
}

internal fun sslAddress(input: String, port: String, realm: String): Pair<GatewayProfile, String> {
    val parts = input.trim().removePrefix("https://").split('/')
    require(parts.size <= 2)
    val path = parts.getOrNull(1).orEmpty()
    val explicit = realm.trim().removePrefix("/")
    require(path.isEmpty() || explicit.isEmpty() || path == explicit)
    val resolved = path.ifEmpty { explicit }
    require(resolved.matches(Regex("[A-Za-z0-9_.-]{0,128}")) && resolved !in listOf(".", ".."))
    return GatewayProfile.parse(parts.first(), port) to resolved
}

internal class LoginPrompt(val gateway: GatewayProfile, val otp: Boolean) {
    val result = java.util.concurrent.CompletableFuture<Pair<String, CharArray>>()
}
