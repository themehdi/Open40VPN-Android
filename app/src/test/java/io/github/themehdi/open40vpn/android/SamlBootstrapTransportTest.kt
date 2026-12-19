// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.EOFException
import java.net.UnknownHostException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.SocketException
import java.net.ProtocolException
import javax.net.ssl.SSLPeerUnverifiedException
import java.net.URL
import java.security.cert.Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SamlBootstrapTransportTest {
    private val profile = GatewayProfile.parse("vpn.example.com", "1001")
    private val uid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val request = SamlProtocol.bootstrapRequest(profile, uid, 49152)
    private val html = """<script>window.location="https://vpn.example.com:1001/saml?0123456789abcdef"</script>"""

    @Test fun postsExactRequestWithoutRedirectOrTrustChanges() {
        val fake = FakeConnection(request.url.toURL(), html.toByteArray())
        val defaultVerifier = fake.hostnameVerifier
        val defaultFactory = fake.sslSocketFactory
        val transport = HttpsSamlBootstrapTransport { url ->
            assertEquals(request.url.toString(), url.toExternalForm())
            fake
        }
        assertEquals(html, transport.fetch(request) { false })
        assertEquals("POST", fake.requestMethod)
        assertEquals("application/x-www-form-urlencoded", fake.getRequestProperty("Content-Type"))
        assertEquals(HttpsSamlBootstrapTransport.USER_AGENT, fake.getRequestProperty("User-Agent"))
        assertEquals("close", fake.getRequestProperty("Connection"))
        assertEquals("UID=$uid&REDIRECT_PORT=49152", fake.sent.toString("US-ASCII"))
        assertFalse(fake.instanceFollowRedirects)
        assertSame(defaultVerifier, fake.hostnameVerifier)
        assertSame(defaultFactory, fake.sslSocketFactory)
        assertTrue(fake.disconnected)
    }

    @Test fun refusesRedirectAndHttpErrorWithoutReadingBody() {
        listOf(302, 401, 500).forEach { status ->
            val fake = FakeConnection(request.url.toURL(), ByteArray(0), status)
            val error = assertThrows(SamlFailure::class.java) {
                HttpsSamlBootstrapTransport { fake }.fetch(request) { false }
            }
            assertTrue(error.message.orEmpty().contains(status.toString()))
            assertFalse(fake.openedInput)
            assertTrue(fake.disconnected)
        }
    }

    @Test fun refusesOversizeEvenWithoutContentLength() {
        val fake = FakeConnection(request.url.toURL(),
            ByteArray(HttpsSamlBootstrapTransport.MAX_RESPONSE_BYTES + 1))
        assertThrows(SamlFailure::class.java) {
            HttpsSamlBootstrapTransport { fake }.fetch(request) { false }
        }
        assertTrue(fake.disconnected)
    }

    @Test fun refusesInvalidUtf8() {
        val fake = FakeConnection(request.url.toURL(), byteArrayOf(0xc3.toByte(), 0x28))
        assertThrows(SamlFailure::class.java) {
            HttpsSamlBootstrapTransport { fake }.fetch(request) { false }
        }
    }

    @Test fun tlsFailureIsRedactedAndNotRetried() {
        val fake = FakeConnection(request.url.toURL(), ByteArray(0), tlsFailure = true)
        var calls = 0
        val error = assertThrows(SamlFailure::class.java) {
            HttpsSamlBootstrapTransport { calls++; fake }.fetch(request) { false }
        }
        assertEquals(1, calls)
        assertTrue(error.message.orEmpty().contains("TLS"))
        assertFalse(error.message.orEmpty().contains(uid))
        assertTrue(fake.disconnected)
    }

    @Test fun cancellationBeforeNetwork() {
        assertThrows(SamlFailure::class.java) {
            HttpsSamlBootstrapTransport { error("Must not open network") }.fetch(request) { true }
        }
    }

    @Test fun networkFailuresAreClassifiedWithoutRawDetails() {
        val errors = listOf(
            UnknownHostException(uid) to "DNS:",
            ConnectException(uid) to "TCP_CONNECT:",
            NoRouteToHostException(uid) to "TCP_ROUTE:",
            SSLPeerUnverifiedException(uid) to "TLS_CERT:",
            SSLHandshakeException(uid) to "TLS_HANDSHAKE:",
            SocketTimeoutException(uid) to "TIMEOUT:",
            IOException(uid, UnknownHostException(uid)) to "DNS:"
        )
        for ((exception, code) in errors) {
            val fake = FakeConnection(request.url.toURL(), ByteArray(0), connectError = exception)
            val result = assertThrows(SamlFailure::class.java) {
                HttpsSamlBootstrapTransport { fake }.fetch(request) { false }
            }
            assertTrue(result.message.orEmpty().startsWith(code))
            assertFalse(result.message.orEmpty().contains(uid))
            assertTrue(fake.disconnected)
        }
    }

    @Test fun responseFailuresIdentifyStageWithoutLeakingServerData() {
        val errors = listOf(
            EOFException(uid) to "HTTP_EOF:",
            IOException("unexpected end of stream $uid") to "HTTP_EOF:",
            ProtocolException(uid) to "HTTP_PROTOCOL:",
            SocketException("Connection reset $uid") to "TCP_RESET:",
            SocketTimeoutException(uid) to "TIMEOUT:",
            IOException(uid) to "IO:"
        )
        for ((exception, code) in errors) {
            val fake = FakeConnection(request.url.toURL(), ByteArray(0), responseError = exception)
            val result = assertThrows(SamlFailure::class.java) {
                HttpsSamlBootstrapTransport { fake }.fetch(request) { false }
            }
            assertTrue(result.message.orEmpty().startsWith(code))
            assertFalse(result.message.orEmpty().contains(uid))
            assertTrue(fake.disconnected)
        }
    }

    private class FakeConnection(
        url: URL,
        private val payload: ByteArray,
        private val status: Int = 200,
        private val tlsFailure: Boolean = false,
        private val connectError: IOException? = null,
        private val responseError: IOException? = null
    ) : HttpsURLConnection(url) {
        val sent = ByteArrayOutputStream()
        var disconnected = false
        var openedInput = false
        override fun connect() { connectError?.let { throw it } }
        override fun disconnect() { disconnected = true }
        override fun usingProxy() = false
        override fun getCipherSuite() = "not-used"
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getServerCertificates(): Array<Certificate> = emptyArray()
        override fun getResponseCode(): Int { responseError?.let { throw it }; return status }
        override fun getContentLengthLong() = -1L
        override fun getOutputStream(): ByteArrayOutputStream {
            if (tlsFailure) throw SSLHandshakeException("sensitive test detail")
            return sent
        }
        override fun getInputStream(): ByteArrayInputStream {
            openedInput = true
            return ByteArrayInputStream(payload)
        }
    }
}
