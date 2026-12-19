// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URL
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException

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
        val connection = try {
            open(request.url.toURL())
        } catch (_: IOException) {
            throw SamlFailure("Could not open the SAML service.")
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
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("Cache-Control", "no-store")
            connection.setFixedLengthStreamingMode(body.size)
            connection.outputStream.use { it.write(body) }
            ensureActive(cancelled)
            val status = connection.responseCode
            if (status != 200) {
                throw SamlFailure("The SAML service returned HTTP $status.")
            }
            if (connection.contentLengthLong > MAX_RESPONSE_BYTES) {
                throw SamlFailure("The SAML service response was too large.")
            }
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
        } catch (_: SSLException) {
            throw SamlFailure("TLS verification or negotiation failed. Check the gateway certificate.")
        } catch (_: java.net.SocketTimeoutException) {
            throw SamlFailure("The SAML service timed out.")
        } catch (_: IOException) {
            throw SamlFailure("Could not communicate with the SAML service.")
        } finally {
            body.fill(0)
            connection.disconnect()
        }
    }

    companion object {
        internal const val MAX_RESPONSE_BYTES = 256 * 1024
        private fun ensureActive(cancelled: () -> Boolean) {
            if (cancelled()) throw SamlFailure("SAML sign-in was cancelled.")
        }
    }
}
