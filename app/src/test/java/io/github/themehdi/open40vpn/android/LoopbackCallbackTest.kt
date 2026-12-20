// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LoopbackCallbackTest {
    private val token = "cafebabefacefeedcafebabefacefeed"
    private val target = "/?tokenid=$token&username=test%40example.com"

    @Test fun validCallbackOnceAndNoTokenInResponse() {
        val listener = LoopbackCallback(5000)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val result = executor.submit<SamlCredentials> { listener.receive() }
            val response = request(listener.port, target)
            assertTrue(response.startsWith("HTTP/1.1 200"))
            assertTrue(response.contains("Cache-Control: no-store"))
            assertTrue(response.contains("Referrer-Policy: no-referrer"))
            assertTrue(response.contains("intent://return#Intent;scheme=open40vpn;package=${BuildConfig.APPLICATION_ID};end"))
            assertTrue(response.contains("Return to Open40VPN"))
            assertFalse(response.contains(token))
            assertFalse(response.contains("test@example.com"))
            result.get(3, TimeUnit.SECONDS).use {
                assertEquals(token, it.token)
                assertEquals("test@example.com", it.username)
            }
            assertThrows(java.io.IOException::class.java) {
                Socket("127.0.0.1", listener.port).close()
            }
        } finally {
            listener.close()
            executor.shutdownNow()
        }
    }

    @Test fun rejectsInvalidRequestsAndStillAcceptsValidCallback() {
        val listener = LoopbackCallback(5000)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val result = executor.submit<SamlCredentials> { listener.receive() }
            assertTrue(request(listener.port, "/", method = "POST").startsWith("HTTP/1.1 400"))
            assertTrue(request(listener.port, target, host = "evil.example").startsWith("HTTP/1.1 400"))
            assertTrue(request(listener.port, "/?tokenid=bad").startsWith("HTTP/1.1 400"))
            assertTrue(request(listener.port, target + "&tokenid=$token").startsWith("HTTP/1.1 400"))
            assertTrue(request(listener.port, target, extra = "Content-Length: 1\r\n").startsWith("HTTP/1.1 400"))
            assertTrue(request(listener.port, target).startsWith("HTTP/1.1 200"))
            result.get(3, TimeUnit.SECONDS).use { assertEquals(token, it.token) }
        } finally {
            listener.close()
            executor.shutdownNow()
        }
    }

    @Test fun timesOut() {
        LoopbackCallback(50).use { listener ->
            val error = assertThrows(SamlFailure::class.java) { listener.receive() }
            assertTrue(error.message.orEmpty().contains("timed out"))
        }
    }

    @Test fun cancelUnblocksWaitingListener() {
        val listener = LoopbackCallback(5000)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val outcome = executor.submit<Boolean> {
                try {
                    listener.receive().close()
                    false
                } catch (_: SamlFailure) {
                    true
                }
            }
            listener.close()
            assertTrue(outcome.get(2, TimeUnit.SECONDS))
        } finally {
            listener.close()
            executor.shutdownNow()
        }
    }

    private fun request(port: Int, target: String, method: String = "GET",
                        host: String = "127.0.0.1:$port", extra: String = ""): String {
        Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port).use { socket ->
            socket.soTimeout = 3000
            socket.getOutputStream().write(
                "$method $target HTTP/1.1\r\nHost: $host\r\n${extra}Connection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
            )
            return socket.getInputStream().readBytes().toString(Charsets.US_ASCII)
        }
    }
}
