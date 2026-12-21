// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.*
import java.io.*
import java.util.concurrent.*
import org.junit.Assert.*
import org.junit.Test

class SplitDnsTest {
    private fun ip(s: String) = InetAddress.getByName(s)
    private val local = ip("10.42.0.7")
    private val public = ip("203.0.113.9")
    private val alias = ip("192.0.2.1")

    @Test fun onlyExternalPublicDnsUsesRelay() {
        val policy = TunnelPolicy()
        policy.address(local)
        policy.route(ip("10.42.0.0"), 16)
        policy.route(alias, 32)
        val external = listOf(public)
        val mapping = policy.splitDns(external, local)
        assertEquals(external, mapping.values.toList())
        assertFalse(alias in mapping)
        assertTrue(policy.splitDns(external + ip("10.42.0.1"), local).isEmpty())
        assertTrue(policy.splitDns(listOf(ip("172.16.1.1")), local).isEmpty())
        policy.route(ip("203.0.113.0"), 24)
        assertTrue(policy.splitDns(external, local).isEmpty())
        policy.route(ip("0.0.0.0"), 1)
        policy.route(ip("128.0.0.0"), 1)
        assertTrue(policy.splitDns(listOf(ip("198.51.100.9")), local).isEmpty())
    }

    @Test fun queryReachesSelectedServerAndReturnsToTun() {
        val loop = ip("127.0.0.1")
        val replies = LinkedBlockingQueue<ByteArray>()
        val query = byteArrayOf(1,2,1,0,0,1,0,0,0,0,0,0,0,0,1,0,1)
        val packet = byteArrayOf(69,0,0,45,0,0,0,0,64,17,0,0) + local.address + alias.address +
            byteArrayOf(18,52,0,53,0,25,0,0) + query
        DatagramSocket(0, loop).use { server ->
            server.soTimeout = 3000
            SplitDns(mapOf(alias to loop), local, 1350, { true }, { false }, { replies.add(it) }, server.localPort).use { relay ->
                val ordinary = packet.clone()
                public.address.copyInto(ordinary, 16)
                assertFalse(relay.consume(ordinary, ordinary.size))
                assertTrue(relay.consume(packet, packet.size))
                val received = DatagramPacket(ByteArray(512), 512)
                server.receive(received)
                assertArrayEquals(query, received.data.copyOf(received.length))
                received.data[2] = 0x81.toByte()
                server.send(received)
                val result = checkNotNull(replies.poll(3, TimeUnit.SECONDS))
                assertArrayEquals(alias.address + local.address, result.copyOfRange(12,20))
                assertArrayEquals(byteArrayOf(0,53,18,52), result.copyOfRange(20,24))
                assertArrayEquals(received.data.copyOf(received.length), result.copyOfRange(28,result.size))
                assertEquals(0, checkSum(result.copyOf(20)))
                val pseudo = alias.address + local.address + byteArrayOf(0,17,0,25)
                assertEquals(0, checkSum(pseudo + result.copyOfRange(20,result.size)))
            }
        }
    }

    private fun checkSum(bytes: ByteArray): Int {
        var sum = 0
        bytes.forEachIndexed { i, b -> sum += (b.toInt() and 255) shl (if (i % 2 == 0) 8 else 0) }
        while (sum > 65535) sum = sum % 65536 + sum / 65536
        return 65535 - sum
    }

    @Test fun migrateAlpha24LoginAndIgnoreOldDnsOverride() {
        val key = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val catalog = ProfileCatalog(key)
        val gateway = GatewayProfile.parse("vpn.example.org", "443")
        val profile = XmlProfile("Test", gateway, "", ProposalProfile.AUTOMATIC, null,
            sslRealm = "staff", passwordLogin = true)
        val saved = catalog.protectLogin(profile, "demo", "test-only".toCharArray())
        val data = ByteArrayOutputStream()
        DataOutputStream(data).use { out ->
            out.writeInt(-6)
            out.writeInt(1)
            out.writeInt(0)
            out.writeUTF(profile.name)
            out.writeUTF(gateway.host)
            out.writeInt(443)
            out.writeUTF("")
            out.writeUTF("")
            out.writeBoolean(false)
            out.writeInt(0)
            profile.options.write(out)
            out.writeBoolean(true)
            out.writeUTF("staff")
            out.writeBoolean(true)
            val login = checkNotNull(saved.sealedLogin)
            out.writeInt(login.size)
            out.write(login)
            out.writeBoolean(true)
        }
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD("open40vpn.profiles.v1".toByteArray())
        val items = catalog.decode(cipher.iv + cipher.doFinal(data.toByteArray())).first
        val restored = catalog.decode(catalog.encode(items, 0)).first.single()
        assertEquals("demo", catalog.openLogin(restored).first)
        assertEquals("staff", restored.sslRealm)
    }
}
