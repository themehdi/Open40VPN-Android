// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.io.EOFException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.ProtocolException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import java.util.Locale
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLHandshakeException

import okhttp3.Call
import okhttp3.EventListener
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody
import okio.BufferedSink

internal class SamlFailure(message: String) : IOException(message)

internal fun interface SamlBootstrapTransport {
    fun directIpv4(): String? = null
    fun bootstrapPath(): String? = null
    fun fetch(request: BootstrapRequest, cancelled: () -> Boolean): String
}

/**
 * FortiGate's IPsec bootstrap uses a one-shot HTTP/1.1 POST with an empty
 * query (the literal trailing '?'). Use the platform TLS trust store and
 * hostname verifier. No redirects, automatic replay, cookies or HTTP cache.
 * A base client with test-only trust roots may be supplied by JVM tests.
 */
internal class Http11SamlBootstrapTransport(
    private val baseClient: OkHttpClient = OkHttpClient(),
    private val mobile: MobileGateway? = null
) : SamlBootstrapTransport {
    private var verifiedAddress: String? = null
    private var verifiedPath: String? = null
    override fun bootstrapPath() = verifiedPath
    override fun directIpv4() = verifiedAddress

    override fun fetch(request: BootstrapRequest, cancelled: () -> Boolean): String {
        verifiedAddress = null
        verifiedPath = null
        var path: String? = null
        var endpoint: String? = null
        ensureActive(cancelled)
        val url = request.url.toASCIIString().toHttpUrlOrNull()
        if (url == null || !url.isHttps || url.encodedPath != "/saml_login" ||
            url.encodedQuery != "" || url.encodedUsername.isNotEmpty() ||
            url.encodedPassword.isNotEmpty() || url.fragment != null
        ) throw SamlFailure("Invalid HTTPS SAML bootstrap URL.")

        var phase = Phase.CONNECT
        val client = baseClient.newBuilder()
            .protocols(listOf(Protocol.HTTP_1_1))
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .cookieJar(okhttp3.CookieJar.NO_COOKIES)
            .cache(null)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            .callTimeout(30, TimeUnit.SECONDS)
            .eventListener(object : EventListener() {
                override fun connectionAcquired(call: Call, connection: okhttp3.Connection) {
                    val address = connection.socket().inetAddress
                    // Observe the established TLS socket only. Leave address selection to
                    // the default client so SAML can use the carrier's IPv6 path.
                    path = null
                    endpoint = if (connection.route().proxy.type() == java.net.Proxy.Type.DIRECT &&
                        connection.handshake() != null
                    ) {
                        if (address is java.net.Inet4Address) {
                            path = "IPv4"
                            address.hostAddress
                        } else {
                            val translated = mobile?.translatedPeer(address)
                            path = if (translated != null) "IPv6 / NAT64" else "IPv6"
                            translated
                        }
                    } else null
                }
                override fun requestHeadersStart(call: Call) { phase = Phase.SEND }
                override fun requestBodyEnd(call: Call, byteCount: Long) { phase = Phase.RESPONSE }
                override fun responseHeadersStart(call: Call) { phase = Phase.RESPONSE }
                override fun responseBodyStart(call: Call) { phase = Phase.BODY }
            })
            .build()

        val body = request.formBody.toByteArray(Charsets.US_ASCII)
        try {
            val post = Request.Builder()
                .url(url)
                .header("User-Agent", USER_AGENT)
                .header("Connection", "close")
                .header("Accept-Encoding", "identity")
                .post(object : RequestBody() {
                    override fun contentType() = request.contentType.toMediaType()
                    override fun contentLength() = body.size.toLong()
                    override fun isOneShot() = true
                    override fun writeTo(sink: BufferedSink) {
                        ensureActive(cancelled)
                        sink.write(body)
                    }
                }).build()
            ensureActive(cancelled)
            client.newCall(post).execute().use { response ->
                ensureActive(cancelled)
                if (response.code != 200) {
                    throw SamlFailure("The SAML service returned HTTP ${response.code}.")
                }
                val payload = response.body
                if (payload.contentLength() > MAX_RESPONSE_BYTES) {
                    throw SamlFailure("The SAML service response was too large.")
                }
                phase = Phase.BODY
                val bytes = readLimited(payload.byteStream(), cancelled)
                try {
                    return Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes)).toString().also {
                            verifiedAddress = endpoint
                            verifiedPath = path
                        }
                } catch (_: java.nio.charset.CharacterCodingException) {
                    throw SamlFailure("The SAML service response was not valid UTF-8.")
                } finally {
                    bytes.fill(0)
                }
            }
        } catch (e: SamlFailure) {
            throw e
        } catch (e: IOException) {
            throw describe(e, phase, cancelled)
        } finally {
            body.fill(0)
        }
    }

    private fun readLimited(input: java.io.InputStream, cancelled: () -> Boolean): ByteArray {
        val response = ByteArrayOutputStream()
        val chunk = ByteArray(4096)
        try {
            while (true) {
                ensureActive(cancelled)
                val count = input.read(chunk)
                if (count < 0) break
                if (response.size() + count > MAX_RESPONSE_BYTES) {
                    throw SamlFailure("The SAML service response was too large.")
                }
                response.write(chunk, 0, count)
            }
            ensureActive(cancelled)
            return response.toByteArray()
        } finally {
            chunk.fill(0)
        }
    }

    internal enum class Phase(val label: String) {
        CONNECT("establishing the HTTPS connection"),
        SEND("sending the SAML request"),
        RESPONSE("waiting for the HTTP response"),
        BODY("reading the HTTP response body")
    }

    /** Report actionable, fixed descriptions. Never expose exception messages,
     * addresses, request bodies, tokens, or certificate details in the UI. */
    internal fun describe(error: IOException, phase: Phase, cancelled: () -> Boolean): SamlFailure {
        if (cancelled()) return SamlFailure("SAML sign-in was cancelled.")
        val causes = generateSequence<Throwable>(error) { it.cause }.take(8).toList()
        fun has(type: Class<*>) = causes.any(type::isInstance)
        // Some platform HTTP clients wrap EOF/reset in a generic IOException.
        // Classify only known phrases, never copy raw platform error messages.
        val descriptions = causes.map { it.message.orEmpty().lowercase(Locale.ROOT) }
        val description = when {
            has(UnknownHostException::class.java) ->
                "DNS: could not resolve the gateway hostname. Check DNS and the gateway name."
            has(SSLPeerUnverifiedException::class.java) || has(CertificateException::class.java) ->
                "TLS_CERT: gateway certificate or hostname verification failed."
            has(SSLHandshakeException::class.java) ->
                "TLS_HANDSHAKE: TLS negotiation or certificate validation failed."
            has(SSLException::class.java) ->
                "TLS: TLS communication failed while ${phase.label}."
            has(NoRouteToHostException::class.java) ->
                "TCP_ROUTE: no route to the gateway. Check the phone's network."
            has(ConnectException::class.java) ->
                "TCP_CONNECT: could not connect to the SAML port. Check reachability and firewall policy."
            has(SocketTimeoutException::class.java) || has(InterruptedIOException::class.java) ->
                "TIMEOUT: timed out while ${phase.label}."
            has(EOFException::class.java) || descriptions.any { "unexpected end of stream" in it || "unexpected eof" in it } ->
                "HTTP_EOF: the server closed the connection early while ${phase.label}."
            has(ProtocolException::class.java) ->
                "HTTP_PROTOCOL: the server returned an invalid or incomplete HTTP response."
            descriptions.any { "connection reset" in it || "broken pipe" in it } ->
                "TCP_RESET: the connection was reset while ${phase.label}."
            has(SocketException::class.java) ->
                "TCP_IO: socket communication failed while ${phase.label}."
            else ->
                "IO: communication failed while ${phase.label}."
        }
        return SamlFailure(description)
    }

    companion object {
        internal val USER_AGENT = "open40vpn/${BuildConfig.VERSION_NAME}"
        internal const val MAX_RESPONSE_BYTES = 256 * 1024
        private fun ensureActive(cancelled: () -> Boolean) {
            if (cancelled()) throw SamlFailure("SAML sign-in was cancelled.")
        }
    }
}
