// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.EOFException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.ProtocolException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import java.util.Locale
import java.net.URL
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLHandshakeException

internal class SamlFailure(message: String) : IOException(message)

internal fun interface SamlBootstrapTransport {
    fun fetch(request: BootstrapRequest, cancelled: () -> Boolean): String
}

/**
 * Normal Android/JVM HTTPS trust and hostname verification. Never follow a
 * redirect, send credentials to a different origin, or log the response.
 * The factory exists for deterministic JVM tests only.
 */
internal class HttpsSamlBootstrapTransport(
    private val open: (URL) -> HttpsURLConnection = {
        it.openConnection() as HttpsURLConnection
    }
) : SamlBootstrapTransport {
    override fun fetch(request: BootstrapRequest, cancelled: () -> Boolean): String {
        ensureActive(cancelled)
        if (!request.url.scheme.equals("https", true)) {
            throw SamlFailure("The SAML service must use HTTPS.")
        }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        var phase = Phase.CONNECT
        val connection = try {
            open(request.url.toURL())
        } catch (e: IOException) {
            throw describe(e, phase, cancelled)
        }
        val body = request.formBody.toByteArray(Charsets.US_ASCII)
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 10_000
            connection.readTimeout = 10_000
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", request.contentType)
            // Match the Linux bootstrap's one-shot request behavior. Identify
            // the actual Android client; never masquerade as FortiClient.
            connection.setRequestProperty("User-Agent", USER_AGENT)
            connection.setRequestProperty("Connection", "close")
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("Cache-Control", "no-store")
            connection.setFixedLengthStreamingMode(body.size)
            connection.connect()
            ensureActive(cancelled)
            phase = Phase.SEND
            connection.outputStream.use { it.write(body) }
            ensureActive(cancelled)
            phase = Phase.RESPONSE
            val status = connection.responseCode
            if (status <= 0) throw SamlFailure("HTTP_PROTOCOL: no valid HTTP response from the SAML service.")
            if (status != 200) {
                throw SamlFailure("The SAML service returned HTTP $status.")
            }
            if (connection.contentLengthLong > MAX_RESPONSE_BYTES) {
                throw SamlFailure("The SAML service response was too large.")
            }
            phase = Phase.BODY
            val response = ByteArrayOutputStream()
            val chunk = ByteArray(4096)
            try {
                connection.inputStream.use { input ->
                    while (true) {
                        ensureActive(cancelled)
                        if (System.nanoTime() >= deadline) throw SamlFailure("SAML request timed out.")
                        val count = input.read(chunk)
                        if (count < 0) break
                        if (response.size() + count > MAX_RESPONSE_BYTES) {
                            throw SamlFailure("The SAML service response was too large.")
                        }
                        response.write(chunk, 0, count)
                    }
                }
                ensureActive(cancelled)
                if (System.nanoTime() >= deadline) throw SamlFailure("SAML request timed out.")
                val bytes = response.toByteArray()
                return try {
                    Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes)).toString()
                } catch (_: java.nio.charset.CharacterCodingException) {
                    throw SamlFailure("The SAML service response was not valid UTF-8.")
                } finally {
                    bytes.fill(0)
                }
            } finally {
                chunk.fill(0)
            }
        } catch (e: SamlFailure) {
            throw e
        } catch (e: IOException) {
            throw describe(e, phase, cancelled)
        } finally {
            body.fill(0)
            connection.disconnect()
        }
    }

    private enum class Phase(val label: String) {
        CONNECT("establishing the HTTPS connection"),
        SEND("sending the SAML request"),
        RESPONSE("waiting for the HTTP response"),
        BODY("reading the HTTP response body")
    }

    /** Report actionable, fixed descriptions. Never expose exception messages,
     * addresses, request bodies, tokens, or certificate details in the UI. */
    private fun describe(error: IOException, phase: Phase, cancelled: () -> Boolean): SamlFailure {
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
            has(SocketTimeoutException::class.java) ->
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
        internal const val USER_AGENT = "open40vpn/0.1.0-alpha03 (Android)"
        internal const val MAX_RESPONSE_BYTES = 256 * 1024
        private fun ensureActive(cancelled: () -> Boolean) {
            if (cancelled()) throw SamlFailure("SAML sign-in was cancelled.")
        }
    }
}
