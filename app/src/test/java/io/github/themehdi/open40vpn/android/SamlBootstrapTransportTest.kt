// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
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

    private class FakeConnection(
        url: URL,
        private val payload: ByteArray,
        private val status: Int = 200,
        private val tlsFailure: Boolean = false
    ) : HttpsURLConnection(url) {
        val sent = ByteArrayOutputStream()
        var disconnected = false
        var openedInput = false
        override fun connect() = Unit
        override fun disconnect() { disconnected = true }
        override fun usingProxy() = false
        override fun getCipherSuite() = "not-used"
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getServerCertificates(): Array<Certificate> = emptyArray()
        override fun getResponseCode() = status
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
