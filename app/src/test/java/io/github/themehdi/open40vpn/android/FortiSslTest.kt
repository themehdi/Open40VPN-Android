// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.*
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Test

class FortiSslTest {
    private val gateway = GatewayProfile.parse("vpn.example.com", "10443")
    private fun profile(realm: String) = XmlProfile("Test", gateway, "", ProposalProfile.AUTOMATIC,
        null, options = ProfileOptions(port = 8020), sslRealm = realm)

    @Test fun startAndRealm() {
        assertEquals("https://vpn.example.com:10443/remote/saml/start?redirect=1&realm=staff",
            SslLogin.start(profile("staff")).url.toString())
        assertFalse(SslLogin.start(profile("")).url.toString().contains("&realm"))
        assertThrows(IllegalArgumentException::class.java) { profile("bad&redirect=2") }
    }

    @Test fun callbackIsStrictAndOneShot() {
        for (target in listOf("/?tokenid=abc", "/?id=", "/?id=x&id=y", "/?id=x%0A", "/?id=a#b", "/?id=a%")) {
            assertNull(SslLogin.callback(target))
        }
        val id = SslLogin.callback("/?id=example%2Bsession")!!.use { it.token.toCharArray() }
        val request = SslRequest(gateway, id)
        assertEquals("example%2Bsession", request.take())
        assertTrue(id.all { it == '\u0000' })
        assertThrows(IllegalStateException::class.java) { request.take() }
    }

    @Test fun loopbackRejectsIkeTokenThenAcceptsSslId() {
        val pool = Executors.newSingleThreadExecutor()
        try {
            LoopbackCallback(5000, 0).use { listener ->
                val result = pool.submit<SamlCredentials> { listener.receive() }
                fun send(target: String) = Socket("127.0.0.1", listener.port).use {
                    it.soTimeout = 3000
                    it.getOutputStream().write(("GET /?$target HTTP/1.1\r\nHost: localhost:${listener.port}\r\n\r\n").toByteArray())
                    it.getInputStream().bufferedReader().readText()
                }
                assertTrue(send("tokenid=wrong").contains("400 Bad Request"))
                val response = send("id=testsession")
                assertTrue(response.contains("200 OK"))
                assertFalse(response.contains("testsession"))
                result.get(3, TimeUnit.SECONDS).use { assertEquals("testsession", it.token) }
            }
        } finally { pool.shutdownNow() }
    }

    @Test fun mixedCatalogPreservesIkeKeyAndSslSettings() {
        val catalog = ProfileCatalog(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        val ike = catalog.protect(XmlProfile("IKE", gateway, "", ProposalProfile.AUTOMATIC, null), "key".toCharArray())
        val (items, count) = catalog.decode(catalog.encode(listOf(ike, profile(""), profile("staff")), 1))
        assertEquals(1, count)
        assertNull(items[0].sslRealm)
        assertEquals("", items[1].sslRealm)
        assertEquals("staff", items[2].sslRealm)
        assertEquals(8020, items[2].options.port)
        assertFalse(items[0].sameKeyScope(items[1]))
        assertNull(items[1].sealedKey)
        catalog.useKey(items[0]) { assertEquals("key", String(it)) }
    }

    private val xml = """<sslvpn-tunnel><assigned-addr ipv4="192.0.2.7"/><dns ip="192.0.2.53"/>"""
    private fun config(extra: String) = FortiConfig().parse(xml + extra + "</sslvpn-tunnel>")

    @Test fun parseRoutesAndDns() {
        assertEquals(0, config("").routes.single().second)
        val split = config("""<split-tunnel-info><addr ip="192.0.2.3" mask="255.255.255.0"/></split-tunnel-info>""")
        assertEquals("192.0.2.0", split.routes.single().first.hostAddress)
        assertEquals(24, split.routes.single().second)
        assertEquals("192.0.2.53", split.dns.single().hostAddress)
    }

    @Test fun largeSplitTablePreservesEveryNetworkWithoutDefaultRoute() {
        val networks = (0 until 128).map { "10.42.$it.0" }
        val entries = networks.joinToString("") { """<addr ip="$it" mask="255.255.255.0"/>""" }
        val split = config("<split-tunnel-info>$entries</split-tunnel-info>")
        assertEquals(networks, split.routes.map { it.first.hostAddress })
        assertTrue(split.routes.all { it.second == 24 })
    }

    @Test fun neverBroadenBrokenSplitPolicy() {
        for (bad in listOf("<split-tunnel-info/>", "<split-tunnel-info><fqdn/></split-tunnel-info>",
            """<split-tunnel-info><addr ip="192.0.2.3" mask="255.0.255.0"/></split-tunnel-info>""")) {
            assertThrows(IllegalArgumentException::class.java) { config(bad) }
        }
        assertThrows(IllegalArgumentException::class.java) { FortiConfig().parse("<!DOCTYPE a><a/>") }
    }

    private fun b(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    @Test fun fortiFrameValidation() {
        val out = ByteArrayOutputStream()
        fun frames(input: ByteArray) = FortiFrames(DataInputStream(input.inputStream()), DataOutputStream(out))
        val payload = b(0xc0, 0x21, 1, 1, 0, 4)
        frames(byteArrayOf()).send(payload)
        assertArrayEquals(b(0, 14, 80, 80, 0, 8, 255, 3) + payload, out.toByteArray())
        assertArrayEquals(b(255, 3) + payload, frames(out.toByteArray()).read())
        for (i in listOf(1, 2, 5)) {
            val invalid = out.toByteArray().apply { this[i] = 1 }
            assertThrows(IllegalArgumentException::class.java) { frames(invalid).read() }
        }
    }

    @Test fun establishOnlyAfterBothDirectionsAndAddressAck() {
        val sent = mutableListOf<ByteArray>()
        val ppp = FortiPpp { sent.add(it) }
        ppp.start()
        val lcp = sent.last()
        val ip = b(0x45,0,0,20) + ByteArray(16)
        assertNull(ppp.accept(b(0,33) + ip))
        ppp.accept(b(192,33,1,44,0,4))
        ppp.accept(lcp.copyOf().apply { this[2] = 2 })
        val request = sent.last()
        assertEquals(128, request[0].toInt() and 255)
        ppp.accept(b(128,33,3,request[3].toInt(),0,10,3,6,192,0,2,7))
        val updated = sent.last()
        ppp.accept(updated.copyOf().apply { this[2] = 2 })
        assertFalse(ppp.ready)
        ppp.accept(b(128,33,1,5,0,4))
        assertTrue(ppp.ready)
        assertEquals("192.0.2.7", ppp.ip.hostAddress)
        assertArrayEquals(ip, ppp.accept(b(0,33) + ip))
        ppp.accept(b(192,33,9,6,0,8,0,0,0,0))
        assertEquals(10, sent.last()[2].toInt())
        assertThrows(IllegalStateException::class.java) { ppp.accept(b(192,33,5,7,0,4)) }
    }

    @Test fun rejectsModifiedAck() {
        val ppp = FortiPpp {}
        ppp.start()
        assertThrows(IllegalStateException::class.java) { ppp.accept(b(192,33,2,1,0,4)) }
    }
    @Test fun directRealmAndCatalog() {
        val (host, realm) = sslAddress("vpn.example.org/staff", "443", "")
        assertEquals("staff", realm)
        assertEquals("vpn.example.org", host.host)
        assertEquals(realm, sslAddress(host.host, "443", "/staff").second)
        assertThrows(IllegalArgumentException::class.java) { sslAddress("vpn.example.org/staff", "443", "other") }
        val catalog = ProfileCatalog(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        val direct = XmlProfile("Direct", host, "", ProposalProfile.AUTOMATIC, null, sslRealm = realm, passwordLogin = true)
        val items = catalog.decode(catalog.encode(listOf(profile(""), direct.withKey(null)), 0)).first
        assertFalse(items.first().passwordLogin)
        assertTrue(items.last().passwordLogin)
        assertThrows(IllegalArgumentException::class.java) { SslLogin.start(items.last()) }
    }

    @Test fun ipv4FrameUsesFullHeaderAndRoundTrips() {
        val ip = b(0x45,0,0,20) + ByteArray(16)
        val output = ByteArrayOutputStream()
        FortiFrames(DataInputStream(byteArrayOf().inputStream()), DataOutputStream(output)).send(b(0,33) + ip)
        assertArrayEquals(b(0,30,80,80,0,24,255,3,0,33) + ip, output.toByteArray())
        val frames = FortiFrames(DataInputStream(output.toByteArray().inputStream()), DataOutputStream(output))
        assertArrayEquals(b(255,3,0,33) + ip, frames.read())
    }

    @Test fun savedLoginIsScopedAndOptional() {
        val catalog = ProfileCatalog(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        fun direct(realm: String) = XmlProfile("Direct", gateway, "", ProposalProfile.AUTOMATIC, null,
            sslRealm = realm, passwordLogin = true)
        val item = catalog.protectLogin(direct("staff"), "demo", "test-only".toCharArray())
        val items = catalog.decode(catalog.encode(listOf(profile(""), item.withKey(null)), 0)).first
        assertNull(items.first().sealedLogin)
        val login = catalog.openLogin(items.last())
        assertEquals("demo", login.first)
        assertArrayEquals("test-only".toCharArray(), login.second)
        assertFalse(item.sameLoginScope(direct("other")))
        assertThrows(java.security.GeneralSecurityException::class.java) {
            catalog.openLogin(direct("other").withLogin(item.sealedLogin))
        }
        assertThrows(IllegalArgumentException::class.java) { profile("").withLogin(item.sealedLogin) }
        assertNull(item.withLogin(null).sealedLogin)
    }

}
