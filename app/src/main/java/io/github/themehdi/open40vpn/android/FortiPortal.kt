// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.InetAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit
import okhttp3.*

/** One verified portal per login. Cookies never leave this gateway. */
internal class FortiPortal(base: OkHttpClient, private val waiting: (Boolean) -> Unit = {}) : AutoCloseable {
    @Volatile private var call: Call? = null
    @Volatile private var stopped = false
    @Volatile private var address: InetAddress? = null
    val endpoint get() = checkNotNull(address)

    private val http = base.newBuilder().proxy(Proxy.NO_PROXY)
        .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
        .protocols(listOf(Protocol.HTTP_1_1)).cookieJar(CookieJar.NO_COOKIES)
        .dns(object : Dns {
            override fun lookup(hostname: String) = address?.let { listOf(it) } ?: base.dns.lookup(hostname)
        })
        .eventListener(object : EventListener() {
            override fun connectionAcquired(call: Call, connection: Connection) {
                check(connection.handshake() != null)
                val current = connection.socket().inetAddress
                check(address == null || address == current)
                address = current
            }
        })
        .callTimeout(15, TimeUnit.SECONDS).build()
    private var cookie = ""

    private fun exchange(g: GatewayProfile, path: String, config: Boolean = false, form: FormBody? = null, push: Boolean = false, failure: (String) -> Unit = {}): String {
        val request = Request.Builder().url("https://${g.host}:${g.samlPort}/remote/$path")
            .header("User-Agent", "Mozilla/5.0 SV1").header("Cache-Control", "no-store")
            .header("Accept-Encoding", "identity").header("Accept", "*/*")
            .header("Pragma", "no-cache")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Content-Length", "0")
        // Credential and MFA submissions must never be replayed, even on HTTP 503.
        if (form != null) request.post(object : RequestBody() {
            override fun contentType() = form.contentType()
            override fun contentLength() = form.contentLength()
            override fun writeTo(sink: okio.BufferedSink) = form.writeTo(sink)
            override fun isOneShot() = true
        })
        if (cookie.isNotEmpty()) request.header("Cookie", cookie)
        val client = if (push) http.newBuilder()
            .readTimeout(90, TimeUnit.SECONDS).callTimeout(95, TimeUnit.SECONDS).build() else http
        val next = client.newCall(request.build())
        call = next
        check(!stopped)
        try {
            next.execute().use { response ->
                check(response.handshake != null)
                if (!response.isSuccessful && (config || response.code != 302)) {
                    failure("SSL VPN request rejected (HTTP ${response.code})")
                    error("Portal rejected request")
                }
                if (cookie.isEmpty()) failure("SSL VPN sign-in returned no valid session cookie (HTTP ${response.code})")
                response.headers("Set-Cookie").map { it.substringBefore(';').trim() }
                    .lastOrNull { it.startsWith("SVPNCOOKIE=") }?.let {
                        if (it == "SVPNCOOKIE=" || it == "SVPNCOOKIE=\"\"") {
                            cookie = ""
                            return@let
                        }
                        require(it.length in 12..8192 && it.all { c -> c.code in 33..126 })
                        cookie = it
                    }
                if (form != null && cookie.isEmpty()) {
                    val source = response.body.source()
                    require(!source.request(16385L))
                    return source.readUtf8()
                }
                if (cookie.isEmpty() && config)
                    failure("SSL VPN session cleared by gateway")
                check(cookie.isNotEmpty())
                // Session exchange only needs validated headers. Some portals keep
                // redirect bodies open without sending a length.
                if (!config) return ""
                val source = response.body.source()
                require(!source.request(524289L))
                return source.readUtf8()
            }
        } finally { call = null }
    }

    private fun password(g: GatewayProfile, realm: String, prompt: (Boolean) -> Pair<String, CharArray>,
                         stage: (String) -> Unit) {
        val (user, password) = prompt(false)
        fun form() = FormBody.Builder().add("username", user).add("realm", realm)
        val login = try {
            form().add("credential", String(password)).add("ajax", "1").build()
        } finally { password.fill('\u0000') }
        stage("SSL VPN login request failed")
        val response = exchange(g, "logincheck", form = login, failure = stage)
        if (cookie.isNotEmpty()) return
        stage("SSL VPN login rejected or unsupported challenge")
        val fields = response.split('&', ',', '\r', '\n').filter { '=' in it }
            .associate { it.substringBefore('=') to it.substringAfter('=') }
        check(!fields["tokeninfo"].isNullOrBlank() && fields["ret"] !in listOf("0", "6"))
        val push = fields["tokeninfo"] == "ftm_push"
        val next = form()
        fun echo(key: String) {
            val value = fields[key].orEmpty()
            require(value.length <= 1024 && value.none { it.isISOControl() })
            next.addEncoded(key, value)
        }
        listOf("reqid", "polid", "grp", "portal", "peer").forEach(::echo)
        val confirm = if (push) {
            // FortiToken Mobile push omits magic, code and code2.
            next.add("ftmpush", "1").build()
        } else {
            val code = prompt(true).second
            try {
                val normalized = String(code).trim().filterNot { it.isWhitespace() }.map {
                    it.digitToIntOrNull()?.digitToChar() ?: it
                }.joinToString("")
                require(normalized.isNotEmpty())
                next.add("code", normalized).add("code2", "")
                echo("magic")
                next.build()
            } finally { code.fill('\u0000') }
        }
        val method = if (push) "FortiToken Push" else "Verification code"
        stage("$method request failed")
        if (push) waiting(true)
        try {
            exchange(g, "logincheck", form = confirm, push = push, failure = { stage("$method · $it") })
            if (cookie.isEmpty()) {
                stage(if (push) "FortiToken approval not received or denied" else "SSL VPN verification code rejected or expired")
                error("No session")
            }
        } catch (e: java.io.InterruptedIOException) {
            stage("$method timed out")
            throw e
        } finally {
            if (push) waiting(false)
        }
    }

    fun allocate(request: SslRequest, prompt: (Boolean) -> Pair<String, CharArray> = { error("No prompt") },
                 stage: (String) -> Unit): FortiConfig {
        val g = request.gateway
        check(!stopped && address == null)
        if (request.directRealm != null) password(g, request.directRealm, prompt, stage)
        else saml(request, stage)
        // Modern tunnel-only portals can deny the web index. Ask for the
        // authorized XML configuration once, as in OpenConnect's Fortinet flow.
        stage("SSL VPN configuration connection failed")
        val xml = exchange(g, "fortisslvpn_xml", config = true) {
            stage("Tunnel configuration · $it")
        }
        stage("SSL VPN configuration unavailable or unsupported")
        return FortiConfig().parse(xml)
    }

    private fun saml(request: SslRequest, stage: (String) -> Unit) {
        val g = request.gateway
        stage("SSL VPN session ID unavailable")
        val id = request.take()
        require(id.isNotEmpty())
        stage("SSL VPN portal connection failed")
        try {
            exchange(g, "saml/auth_id?id=$id", failure = stage)
        } catch (e: java.io.IOException) {
            // Never surface exception messages, URLs or gateway response bodies.
            stage(when (e) {
                is java.net.UnknownHostException -> "SSL VPN portal DNS lookup failed"
                is java.net.SocketTimeoutException -> "SSL VPN portal timed out"
                is java.net.ConnectException -> "SSL VPN portal unreachable"
                is java.net.ProtocolException -> "SSL VPN invalid portal response"
                else -> "SSL VPN portal connection interrupted"
            })
            throw e
        }
    }

    fun takeCookie(): String {
        check(!stopped && cookie.isNotEmpty())
        return cookie.also { cookie = "" }
    }

    fun cancel() {
        stopped = true
        call?.cancel()
    }

    override fun close() {
        cancel()
        cookie = ""
        http.connectionPool.evictAll()
    }
}
