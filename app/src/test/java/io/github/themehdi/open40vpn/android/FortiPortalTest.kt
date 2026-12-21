// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.InetAddress
import javax.net.ssl.SSLException
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.*
import org.junit.Test

class FortiPortalTest {
    private fun portal(san: String = "127.0.0.1", waiting: (Boolean) -> Unit = {}, block: (MockWebServer, FortiPortal, SslRequest) -> Unit) {
        val cert = HeldCertificate.Builder().commonName("Test only").addSubjectAlternativeName(san).build()
        val tls = HandshakeCertificates.Builder().heldCertificate(cert).build()
        val trust = HandshakeCertificates.Builder().addTrustedCertificate(cert.certificate).build()
        MockWebServer().use { server ->
            server.useHttps(tls.sslSocketFactory(), false)
            server.start(InetAddress.getByName("127.0.0.1"), 0)
            val base = OkHttpClient.Builder().sslSocketFactory(trust.sslSocketFactory(), trust.trustManager).build()
            val gateway = GatewayProfile.parse("127.0.0.1", server.port.toString())
            FortiPortal(base, waiting).use { portal ->
                SslRequest(gateway, "test%2Bid".toCharArray()).use { block(server, portal, it) }
            }
        }
    }

    @Test fun exchangesOnceAndKeepsCookieOnVerifiedGateway() = portal { server, client, request ->
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", "https://elsewhere.example/")
            .setHeader("Set-Cookie", "SVPNCOOKIE=testonly; Secure; HttpOnly"))
        server.enqueue(MockResponse().setBody("""<sslvpn-tunnel><assigned-addr ipv4="192.0.2.9"/><dns ip="192.0.2.53"/></sslvpn-tunnel>"""))
        assertEquals("192.0.2.9", client.allocate(request) {}.assigned?.hostAddress)
        assertEquals("127.0.0.1", client.endpoint.hostAddress)
        assertEquals(2, server.requestCount)
        val first = server.takeRequest()
        assertEquals("/remote/saml/auth_id?id=test%2Bid", first.path)
        assertNull(first.getHeader("Cookie"))
        val recorded = server.takeRequest()
        assertEquals("/remote/fortisslvpn_xml", recorded.path)
        assertEquals("SVPNCOOKIE=testonly", recorded.getHeader("Cookie"))
        assertEquals("SVPNCOOKIE=testonly", client.takeCookie())
        assertThrows(IllegalStateException::class.java) { client.takeCookie() }
    }

    @Test fun missingCookieStopsBeforeAllocation() = portal { server, client, request ->
        server.enqueue(MockResponse().setBody("login required"))
        var stage = ""
        assertThrows(IllegalStateException::class.java) { client.allocate(request) { stage = it } }
        assertEquals("SSL VPN sign-in returned no valid session cookie (HTTP 200)", stage)
        assertEquals(1, server.requestCount)
    }

    @Test fun rejectionShowsOnlyStatusWithoutFollowingOrRetrying() = portal { server, client, request ->
        server.enqueue(MockResponse().setResponseCode(403).setBody("private server details"))
        var stage = ""
        assertThrows(IllegalStateException::class.java) { client.allocate(request) { stage = it } }
        assertEquals("SSL VPN request rejected (HTTP 403)", stage)
        assertEquals(1, server.requestCount)
    }

    @Test fun wrongCertificateCannotReceiveSession() = portal("other.example") { server, client, request ->
        assertThrows(SSLException::class.java) { client.allocate(request) {} }
        assertEquals(0, server.requestCount)
    }

    @Test fun cancelledBeforeSending() = portal { server, client, request ->
        client.cancel()
        assertThrows(IllegalStateException::class.java) { client.allocate(request) {} }
        assertEquals(0, server.requestCount)
    }

    @Test fun passwordAndOtpUseSeparatePosts() = portal { server, client, sample ->
        val password = "a&b+".toCharArray()
        val otp = "۱۲۳ ۴۵۶".toCharArray()
        server.enqueue(MockResponse().setBody("ret=2,tokeninfo=otp,reqid=9,magic=one%2Btwo,grp=staff"))
        server.enqueue(MockResponse().setHeader("Set-Cookie", "SVPNCOOKIE=accepted; Secure"))
        server.enqueue(MockResponse().setBody("""<sslvpn-tunnel><assigned-addr ipv4="192.0.2.9"/></sslvpn-tunnel>"""))
        SslRequest(sample.gateway, charArrayOf(), "staff").use { direct ->
            client.allocate(direct, { second -> "demo" to if (second) otp else password }) {}
        }
        assertTrue(password.all { it.code == 0 } && otp.all { it.code == 0 })
        val first = server.takeRequest()
        assertEquals("/remote/logincheck", first.path)
        assertEquals("POST", first.method)
        val body = first.body.readUtf8()
        assertTrue(body.contains("realm=staff") && body.contains("credential=a%26b%2B"))
        val second = server.takeRequest().body.readUtf8()
        assertTrue(second.contains("code=123456") && second.contains("magic=one%2Btwo"))
        assertFalse(second.contains("credential"))
        assertEquals("SVPNCOOKIE=accepted", server.takeRequest().getHeader("Cookie"))
    }

    @Test fun noOtpWhenLoginAcceptedAndConfigurationDenied() = portal { server, client, sample ->
        server.enqueue(MockResponse().setHeader("Set-Cookie", "SVPNCOOKIE=test; Secure"))
        server.enqueue(MockResponse().setResponseCode(403))
        var message = ""
        SslRequest(sample.gateway, charArrayOf(), "").use { direct ->
            assertThrows(IllegalStateException::class.java) {
                client.allocate(direct, { assertFalse(it); "demo" to charArrayOf('x') }) { message = it }
            }
        }
        assertTrue(message.contains("configuration") && message.contains("403"))
        assertEquals(2, server.requestCount)
    }

    @Test fun samlAllocationStopsOnSessionRemoval() = portal { server, client, sample ->
        server.enqueue(MockResponse().setHeader("Set-Cookie", "SVPNCOOKIE=test; Secure"))
        server.enqueue(MockResponse().setHeader("Set-Cookie", "SVPNCOOKIE=; Max-Age=0"))
        var message = ""
        assertThrows(IllegalStateException::class.java) { client.allocate(sample) { message = it } }
        assertTrue(message.contains("configuration") && message.contains("cleared"))
        assertEquals(2, server.requestCount)
    }

    @Test fun samlTunnelDenialStopsWithoutRedirectOrRetry() = portal { server, client, sample ->
        server.enqueue(MockResponse().setHeader("Set-Cookie", "SVPNCOOKIE=test; Secure"))
        server.enqueue(MockResponse().setResponseCode(403).setBody("private"))
        var message = ""
        assertThrows(IllegalStateException::class.java) { client.allocate(sample) { message = it } }
        assertEquals("Tunnel configuration · SSL VPN request rejected (HTTP 403)", message)
        assertEquals(2, server.requestCount)
        server.takeRequest()
        assertEquals("/remote/fortisslvpn_xml", server.takeRequest().path)
    }

    @Test fun pushWaitsOnceAndRequiresSessionBeforeConfiguration() {
        val states = mutableListOf<Boolean>()
        portal(waiting = { states.add(it) }) { server, client, sample ->
            server.enqueue(MockResponse().setBody("ret=2,tokeninfo=ftm_push,reqid=7,polid=4,grp=team,portal=default,peer=2,magic=unused"))
            server.enqueue(MockResponse().setHeader("Set-Cookie", "SVPNCOOKIE=approved; Secure"))
            server.enqueue(MockResponse().setBody("""<sslvpn-tunnel><assigned-addr ipv4="192.0.2.9"/></sslvpn-tunnel>"""))
            val direct = SslRequest(sample.gateway, charArrayOf(), "staff")
            client.allocate(direct, { assertFalse(it); "demo" to charArrayOf('x') }) {}
            assertEquals(listOf(true, false), states)
            assertEquals(3, server.requestCount)
            server.takeRequest()
            val second = server.takeRequest()
            assertEquals("/remote/logincheck", second.path)
            assertEquals("username=demo&realm=staff&reqid=7&polid=4&grp=team&portal=default&peer=2&ftmpush=1", second.body.readUtf8())
            assertEquals("SVPNCOOKIE=approved", server.takeRequest().getHeader("Cookie"))
        }
    }

    @Test fun deniedPushDoesNotRetryOrPromptForCode() = portal { server, client, sample ->
        server.enqueue(MockResponse().setBody("ret=2&tokeninfo=ftm_push&reqid=8"))
        server.enqueue(MockResponse().setBody("ret=0"))
        val direct = SslRequest(sample.gateway, charArrayOf(), "")
        var message = ""
        assertThrows(IllegalStateException::class.java) {
            client.allocate(direct, { assertFalse(it); "demo" to charArrayOf('x') }) { message = it }
        }
        assertEquals("FortiToken approval not received or denied", message)
        assertEquals(2, server.requestCount)
    }

    @Test fun pushNotReplayedOnServiceUnavailable() = portal { server, client, sample ->
        server.enqueue(MockResponse().setBody("ret=2,tokeninfo=ftm_push,reqid=8"))
        server.enqueue(MockResponse().setResponseCode(503).setHeader("Retry-After", "0"))
        server.enqueue(MockResponse().setResponseCode(403))
        val direct = SslRequest(sample.gateway, charArrayOf(), "")
        assertThrows(IllegalStateException::class.java) {
            client.allocate(direct, { assertFalse(it); "demo" to charArrayOf('x') }) {}
        }
        assertEquals(2, server.requestCount)
    }
}
