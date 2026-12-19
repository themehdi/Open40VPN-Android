// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SamlSessionTest {
    private val profile = GatewayProfile.parse("vpn.example.com", "1001")
    private val uid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val token = "cafebabefacefeedcafebabefacefeed"
    private val startUrl = "https://vpn.example.com:1001/saml?0123456789abcdef"

    @Test fun bindsBeforePostAndReceivesCallback() {
        var port = 0
        val transport = SamlBootstrapTransport { request, _ ->
            port = request.formBody.substringAfter("REDIRECT_PORT=").toInt()
            assertTrue(port > 0)
            assertEquals("UID=$uid&REDIRECT_PORT=$port", request.formBody)
            Socket("127.0.0.1", port).close() // listener must already be bound
            """<script>window.location="$startUrl"</script>"""
        }
        val executor = Executors.newSingleThreadExecutor()
        SamlSession(transport).use { session ->
            try {
                assertEquals(startUrl, session.prepare(profile, uid).url.toString())
                val result = executor.submit<SamlCredentials> { session.receive() }
                Socket("127.0.0.1", port).use { socket ->
                    socket.soTimeout = 3000
                    socket.getOutputStream().write(
                        "GET /?tokenid=$token HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n".toByteArray()
                    )
                    assertTrue(socket.getInputStream().readBytes().toString(Charsets.UTF_8)
                        .startsWith("HTTP/1.1 200"))
                }
                result.get(3, TimeUnit.SECONDS).use { assertEquals(token, it.token) }
                assertThrows(SamlFailure::class.java) { session.receive() }
            } finally {
                executor.shutdownNow()
            }
        }
    }

    @Test fun handoffUsesBootstrapUidAndClearsPasswordEvenOnConsumerFailure() {
        var port = 0
        val transport = SamlBootstrapTransport { request, _ ->
            port = request.formBody.substringAfter("REDIRECT_PORT=").toInt()
            """<script>window.location="$startUrl"</script>"""
        }
        val executor = Executors.newSingleThreadExecutor()
        SamlSession(transport).use { session ->
            try {
                session.prepare(profile, uid)
                var observed: CharArray? = null
                val result = executor.submit<Boolean> {
                    assertThrows(IllegalStateException::class.java) {
                        session.consumeForIke { gateway, identity, password ->
                            assertEquals(profile.host, gateway.host)
                            assertEquals(profile.samlPort, gateway.samlPort)
                            assertEquals(uid, identity)
                            assertEquals(token, String(password))
                            observed = password
                            error("Synthetic engine failure")
                        }
                    }
                    true
                }
                Socket("127.0.0.1", port).use { socket ->
                    socket.soTimeout = 3000
                    socket.getOutputStream().write(
                        "GET /?tokenid=$token&username=other HTTP/1.1\r\nHost: localhost:$port\r\n\r\n".toByteArray()
                    )
                    assertTrue(socket.getInputStream().readBytes().toString(Charsets.UTF_8)
                        .startsWith("HTTP/1.1 200"))
                }
                assertTrue(result.get(3, TimeUnit.SECONDS))
                assertTrue(observed!!.all { it == '\u0000' })
                assertThrows(SamlFailure::class.java) { session.consumeForIke { _, _, _ -> } }
            } finally {
                executor.shutdownNow()
            }
        }
    }

    @Test fun invalidStartClosesListener() {
        var port = 0
        val transport = SamlBootstrapTransport { request, _ ->
            port = request.formBody.substringAfter("REDIRECT_PORT=").toInt()
            "not a start URL"
        }
        SamlSession(transport).use { session ->
            assertThrows(SamlProtocolException::class.java) { session.prepare(profile, uid) }
            assertThrows(java.io.IOException::class.java) { Socket("127.0.0.1", port).close() }
        }
    }

    @Test fun closedSessionDoesNotOpenNetwork() {
        val session = SamlSession(SamlBootstrapTransport { _, _ -> error("Must not contact gateway") })
        session.close()
        assertThrows(SamlFailure::class.java) { session.prepare(profile, uid) }
    }
}
