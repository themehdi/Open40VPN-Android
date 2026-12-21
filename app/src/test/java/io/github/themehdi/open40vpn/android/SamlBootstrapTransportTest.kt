// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.NoRouteToHostException
import java.net.ProtocolException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SamlBootstrapTransportTest {
    private val uid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val form = "UID=$uid&REDIRECT_PORT=49152"
    private val html = """<script>window.location="https://vpn.example.com:1001/saml?0123456789abcdef"</script>"""

    private fun request(server: MockWebServer) = SamlProtocol.bootstrapRequest(
        GatewayProfile.parse("127.0.0.1", server.port.toString()), uid, 49152
    )

    private fun withServer(
        san: String = "127.0.0.1",
        mobile: MobileGateway? = null,
        bindHost: String = "127.0.0.1",
        block: (MockWebServer, Http11SamlBootstrapTransport) -> Unit
    ) {
        val certificate = HeldCertificate.Builder()
            .commonName("test only")
            .addSubjectAlternativeName(san)
            .build()
        val serverTls = HandshakeCertificates.Builder().heldCertificate(certificate).build()
        val clientTls = HandshakeCertificates.Builder().addTrustedCertificate(certificate.certificate).build()
        MockWebServer().use { server ->
            server.useHttps(serverTls.sslSocketFactory(), false)
            server.start(InetAddress.getByName(bindHost), 0)
            val client = OkHttpClient.Builder()
                .apply {
                    if (mobile != null) dns(object : okhttp3.Dns {
                        override fun lookup(hostname: String) =
                            if (bindHost == "::1") listOf(InetAddress.getByName("::1"), InetAddress.getByName("127.0.0.1"))
                            else listOf(InetAddress.getByName(bindHost))
                    })
                }
                .sslSocketFactory(clientTls.sslSocketFactory(), clientTls.trustManager)
                .build()
            try {
                block(server, Http11SamlBootstrapTransport(client, mobile))
            } finally {
                client.connectionPool.evictAll()
                client.dispatcher.executorService.shutdown()
            }
        }
    }

    @Test fun mobileDualStackCanBootstrapOnIpv6EvenWithAnARecord() =
        withServer("vpn.example.com", MobileGateway(null), "::1") { server, transport ->
            val profile = GatewayProfile.parse("vpn.example.com", server.port.toString())
            server.enqueue(MockResponse().setBody(html))
            assertEquals(html, transport.fetch(SamlProtocol.bootstrapRequest(profile, uid, 49152)) { false })
            assertEquals("IPv6", transport.bootstrapPath())
            assertEquals(null, transport.directIpv4())
            assertEquals("vpn.example.com:${server.port}", server.takeRequest().getHeader("Host"))
            assertEquals(1, server.requestCount)
        }

    @Test fun mobileIpv4PreservesHostnameAndSendsOnce() =
        withServer("vpn.example.com", MobileGateway(null)) { server, transport ->
            val profile = GatewayProfile.parse("vpn.example.com", server.port.toString())
            server.enqueue(MockResponse().setBody(html))
            assertEquals(html, transport.fetch(SamlProtocol.bootstrapRequest(profile, uid, 49152)) { false })
            assertEquals("127.0.0.1", transport.directIpv4())
            assertEquals("vpn.example.com:${server.port}", server.takeRequest().getHeader("Host"))
            assertEquals(1, server.requestCount)
        }

    @Test fun sendsExactHttp11RequestOverVerifiedTls() = withServer { server, transport ->
        server.enqueue(MockResponse().setBody(html))
        assertEquals(html, transport.fetch(request(server)) { false })
        assertEquals("127.0.0.1", transport.directIpv4())
        val recorded = checkNotNull(server.takeRequest(2, TimeUnit.SECONDS))
        assertEquals("POST /saml_login? HTTP/1.1", recorded.requestLine)
        assertEquals("127.0.0.1:${server.port}", recorded.getHeader("Host"))
        assertEquals("application/x-www-form-urlencoded", recorded.getHeader("Content-Type"))
        assertEquals(form.length.toString(), recorded.getHeader("Content-Length"))
        assertEquals(Http11SamlBootstrapTransport.USER_AGENT, recorded.getHeader("User-Agent"))
        assertEquals("close", recorded.getHeader("Connection"))
        assertEquals("identity", recorded.getHeader("Accept-Encoding"))
        assertEquals(null, recorded.getHeader("Transfer-Encoding"))
        assertEquals(form, recorded.body.readUtf8())
        assertEquals(1, server.requestCount)
    }

    @Test fun refusesRedirectAndDoesNotReplayPost() = withServer { server, transport ->
        for (status in listOf(302, 307, 401, 503)) {
            server.enqueue(MockResponse().setResponseCode(status)
                .setHeader("Location", server.url("/unexpected").toString())
                .setHeader("Retry-After", "0"))
            val error = assertThrows(SamlFailure::class.java) {
                transport.fetch(request(server)) { false }
            }
            assertTrue(error.message.orEmpty().contains(status.toString()))
        }
        assertEquals(4, server.requestCount)
    }

    @Test fun classifiesEofWithoutReplay() = withServer { server, transport ->
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
        val error = assertThrows(SamlFailure::class.java) {
            transport.fetch(request(server)) { false }
        }
        assertTrue(error.message.orEmpty(), error.message.orEmpty().startsWith("HTTP_EOF:") ||
            error.message.orEmpty().startsWith("TCP_RESET:"))
        assertTrue(error.message.orEmpty().contains("waiting for the HTTP response"))
        assertEquals(1, server.requestCount)
    }

    @Test fun refusesOversizeEvenWithoutContentLength() = withServer { server, transport ->
        server.enqueue(MockResponse().setChunkedBody(
            Buffer().write(ByteArray(Http11SamlBootstrapTransport.MAX_RESPONSE_BYTES + 1)), 4096
        ))
        val error = assertThrows(SamlFailure::class.java) {
            transport.fetch(request(server)) { false }
        }
        assertTrue(error.message.orEmpty().contains("too large"))
    }

    @Test fun refusesInvalidUtf8() = withServer { server, transport ->
        server.enqueue(MockResponse().setBody(Buffer().write(byteArrayOf(0xc3.toByte(), 0x28))))
        val error = assertThrows(SamlFailure::class.java) {
            transport.fetch(request(server)) { false }
        }
        assertTrue(error.message.orEmpty().contains("UTF-8"))
    }

    @Test fun productionTrustRejectsUntrustedCertificate() = withServer { server, _ ->
        val error = assertThrows(SamlFailure::class.java) {
            Http11SamlBootstrapTransport().fetch(request(server)) { false }
        }
        assertTrue(error.message.orEmpty().startsWith("TLS"))
        // No HTTP POST reached the server.
        assertEquals(0, server.requestCount)
    }

    @Test fun trustedCertificateWithWrongHostnameIsRejected() = withServer("localhost") { server, transport ->
        val error = assertThrows(SamlFailure::class.java) {
            transport.fetch(request(server)) { false }
        }
        assertEquals(null, transport.directIpv4())
        assertTrue(error.message.orEmpty().startsWith("TLS_CERT:"))
        assertEquals(0, server.requestCount)
    }

    @Test fun cancellationBeforeNetwork() = withServer { server, transport ->
        assertThrows(SamlFailure::class.java) {
            transport.fetch(request(server)) { true }
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun networkFailuresAreClassifiedWithoutRawDetails() {
        val transport = Http11SamlBootstrapTransport()
        val errors = listOf(
            UnknownHostException(uid) to "DNS:",
            ConnectException(uid) to "TCP_CONNECT:",
            NoRouteToHostException(uid) to "TCP_ROUTE:",
            SSLPeerUnverifiedException(uid) to "TLS_CERT:",
            SSLHandshakeException(uid) to "TLS_HANDSHAKE:",
            SocketTimeoutException(uid) to "TIMEOUT:",
            IOException(uid, UnknownHostException(uid)) to "DNS:",
            EOFException(uid) to "HTTP_EOF:",
            IOException("unexpected end of stream $uid") to "HTTP_EOF:",
            ProtocolException(uid) to "HTTP_PROTOCOL:",
            SocketException("Connection reset $uid") to "TCP_RESET:",
            IOException(uid) to "IO:"
        )
        for ((exception, code) in errors) {
            val result = transport.describe(exception, Http11SamlBootstrapTransport.Phase.RESPONSE) { false }
            assertTrue(result.message.orEmpty(), result.message.orEmpty().startsWith(code))
            assertFalse(result.message.orEmpty().contains(uid))
        }
    }
}
