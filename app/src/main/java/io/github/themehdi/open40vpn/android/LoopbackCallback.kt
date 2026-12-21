// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit

/**
 * One-shot HTTP receiver. IPv4 loopback only; no access logs or token echo.
 * A well-formed callback is not authenticated: the native IKE engine must
 * authenticate the peer and verify the token before reporting a connection.
 */
internal class LoopbackCallback(
    timeoutMillis: Long = 300_000,
    private val sslPort: Int? = null
) : AutoCloseable {
    private val lock = Any()
    private val server = ServerSocket()
    private val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
    @Volatile private var closed = false
    private var client: Socket? = null
    val port: Int

    init {
        require(timeoutMillis in 1..300_000)
        try {
            server.bind(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), sslPort ?: 0), 4)
            server.soTimeout = 250
            port = server.localPort
        } catch (_: IOException) {
            runCatching { server.close() }
            throw SamlFailure(if (sslPort == null) "Could not bind the local SAML callback."
                else "SSL VPN callback port is unavailable. Close other VPN sign-ins and retry.")
        }
    }

    fun receive(): SamlCredentials {
        var attempts = 0
        try {
            while (!closed && System.nanoTime() < deadline && attempts < 24) {
                val socket = try {
                    server.accept()
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: IOException) {
                    throw SamlFailure(if (closed) "SAML sign-in was cancelled." else "Local callback failed.")
                }
                attempts++
                synchronized(lock) {
                    if (closed) {
                        runCatching { socket.close() }
                        throw SamlFailure("SAML sign-in was cancelled.")
                    }
                    client = socket
                }
                var credentials: SamlCredentials? = null
                try {
                    socket.soTimeout = 1000
                    credentials = parseRequest(socket)
                    if (credentials != null && !closed && System.nanoTime() < deadline) {
                        respond(socket, true)
                        if (closed) throw SamlFailure("SAML sign-in was cancelled.")
                        val accepted = credentials
                        credentials = null
                        return accepted
                    }
                    respond(socket, false)
                } catch (_: IOException) {
                    // Malformed, disconnected or stalled browser requests do not
                    // consume the valid callback. The overall deadline still applies.
                } catch (_: SamlProtocolException) {
                    respond(socket, false)
                } finally {
                    credentials?.close()
                    runCatching { socket.close() }
                    synchronized(lock) { if (client === socket) client = null }
                }
            }
            throw SamlFailure(
                when {
                    closed -> "SAML sign-in was cancelled."
                    attempts >= 24 -> "Too many invalid local callback requests."
                    else -> "SAML sign-in timed out."
                }
            )
        } finally {
            close()
        }
    }

    private fun parseRequest(socket: Socket): SamlCredentials? {
        if (!socket.inetAddress.isLoopbackAddress) return null
        val requestDeadline = minOf(deadline, System.nanoTime() + TimeUnit.SECONDS.toNanos(4))
        val input = BufferedInputStream(socket.getInputStream())
        val line = readLine(input, 4200, requestDeadline) ?: return null
        val parts = line.split(' ')
        if (parts.size != 3 || parts[0] != "GET" || parts[2] !in setOf("HTTP/1.0", "HTTP/1.1")) {
            return null
        }
        var host: String? = null
        var contentLengthSeen = false
        var headerBytes = 0
        while (true) {
            val header = readLine(input, 2048, requestDeadline) ?: return null
            headerBytes += header.length + 2
            if (headerBytes > 8192) return null
            if (header.isEmpty()) break
            val colon = header.indexOf(':')
            if (colon <= 0 || !header.substring(0, colon).matches(HEADER_NAME)) return null
            val name = header.substring(0, colon)
            val value = header.substring(colon + 1).trim()
            when {
                name.equals("Host", true) -> {
                    if (host != null) return null
                    host = value
                }
                name.equals("Content-Length", true) -> {
                    if (contentLengthSeen || value != "0") return null
                    contentLengthSeen = true
                }
                name.equals("Transfer-Encoding", true) -> return null
            }
        }
        if (host != "127.0.0.1:$port" && !host.equals("localhost:$port", true)) return null
        return if (sslPort != null) SslLogin.callback(parts[1]) else SamlProtocol.parseCallbackTarget(parts[1])
    }

    /** Strict CRLF, printable ASCII only (UTF-8 callback values are percent encoded). */
    private fun readLine(input: InputStream, max: Int, requestDeadline: Long): String? {
        val result = StringBuilder()
        while (!closed && System.nanoTime() < requestDeadline) {
            val next = input.read()
            if (next == 13) {
                if (input.read() != 10) return null
                return result.toString()
            }
            if (next !in 32..126 || result.length >= max) return null
            result.append(next.toChar())
        }
        return null
    }

    private fun respond(socket: Socket, accepted: Boolean) {
        val status = if (accepted) "200 OK" else "400 Bad Request"
        val body = if (accepted) {
            // Navigation only. The intent carries no credentials and cannot complete SAML.
            val link = "intent://return#Intent;scheme=open40vpn;package=${BuildConfig.APPLICATION_ID};end"
            """<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1">
                <meta http-equiv="refresh" content="0;url=$link"><title>Open40VPN</title></head>
                <body><h2>Callback received</h2><p>Continue in the app to check VPN status.</p>
                <h2><a href="$link">Return to Open40VPN</a></h2></body></html>"""
        } else {
            "Invalid callback. Return to Open40VPN."
        }
        val response = "HTTP/1.1 $status\r\nContent-Type: text/html; charset=utf-8\r\n" +
            "Content-Length: ${body.toByteArray(Charsets.UTF_8).size}\r\n" +
            "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n" +
            "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'\r\n" +
            "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n$body"
        runCatching {
            socket.getOutputStream().apply {
                write(response.toByteArray(Charsets.UTF_8))
                flush()
            }
        }
    }

    override fun close() {
        synchronized(lock) {
            closed = true
            runCatching { client?.close() }
            runCatching { server.close() }
            client = null
        }
    }

    companion object {
        private val HEADER_NAME = Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
    }
}
