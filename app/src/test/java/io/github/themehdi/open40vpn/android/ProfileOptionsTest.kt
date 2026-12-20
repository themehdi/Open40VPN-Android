// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.InetAddress
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Test

class ProfileOptionsTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val catalog = ProfileCatalog(key)
    private fun item(host: String = "vpn.example", port: String = "1001", group: String = "test",
                     id: String = "", settings: ProfileOptions = ProfileOptions()) =
        XmlProfile("Example", GatewayProfile.parse(host, port), group, ProposalProfile.AES256_SHA256,
            null, id, options = settings)

    @Test fun previousCatalogPreservesKeyAndDefaults() {
        val wrapped = catalog.protect(item(), "synthetic".toCharArray()).sealedKey!!
        val old = ByteArrayOutputStream()
        DataOutputStream(old).use {
            it.writeInt(1)
            it.writeInt(1)
            it.writeUTF("Example")
            it.writeUTF("vpn.example")
            it.writeInt(1001)
            it.writeUTF("test")
            it.writeUTF("")
            it.writeBoolean(true)
            ProposalProfile.AES256_SHA256.inputs.forEach(it::writeUTF)
            it.writeInt(wrapped.size)
            it.write(wrapped)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD("open40vpn.profiles.v1".toByteArray())
        val (items, count) = catalog.decode(cipher.iv + cipher.doFinal(old.toByteArray()))
        val restored = catalog.decode(catalog.encode(items, count)).first.single()
        assertArrayEquals(intArrayOf(500,37800,9000,30,45,1400,1), restored.options.nativeValues())
        catalog.useKey(restored) { assertArrayEquals("synthetic".toCharArray(), it) }
    }

    @Test fun customOptionsSurviveEncryptionAndKeyReplacement() {
        val options = ProfileOptions("Example profile", 505, 3600, 1800, 0, 25, 1340, false,
            "192.0.2.1,192.0.2.2", RouteRequirement.SPLIT)
        val saved = catalog.protect(item(settings = options), "synthetic".toCharArray())
        val loaded = catalog.decode(catalog.encode(listOf(saved), 0)).first.single().withKey(null)
        assertNull(loaded.sealedKey)
        assertArrayEquals(intArrayOf(505,3600,1800,0,25,1340,0), loaded.options.nativeValues())
        assertEquals(options.routing, loaded.options.routing)
        assertEquals(options.description, loaded.options.description)
        assertEquals(options.dns, loaded.options.dns)
    }

    @Test fun keyScopeDoesNotCrossEndpointsOrIdentities() {
        val original = item()
        assertTrue(original.sameKeyScope(item(settings = ProfileOptions(mtu = 1350))))
        listOf(item("other.example"), item(port = "443"), item(group = "other"), item(id = "other.example"),
            item(settings = ProfileOptions(port = 501))).forEach { assertFalse(original.sameKeyScope(it)) }
    }

    @Test fun invalidInputsFailBeforeStarting() {
        for (dns in listOf("hostname", "127.0.0.1", "1.2.3.4,", "300.1.1.1", "224.1.1.1"))
            assertThrows(IllegalArgumentException::class.java) { ProfileOptions(dns = dns) }
        assertThrows(IllegalArgumentException::class.java) { ProfileOptions(ikeLife = 0) }
        assertThrows(IllegalArgumentException::class.java) { ProfileOptions(port = 65536) }
        assertThrows(IllegalArgumentException::class.java) { ProfileOptions(mtu = 65535) }
    }

    @Test fun routeRequirementCannotExpandTheGatewayPolicy() {
        val plan = TunnelPolicy()
        plan.route(InetAddress.getByName("0.0.0.0"), 1)
        assertTrue(plan.matches(RouteRequirement.AUTO))
        assertTrue(plan.matches(RouteRequirement.SPLIT))
        assertFalse(plan.matches(RouteRequirement.FULL))
        plan.route(InetAddress.getByName("128.0.0.0"), 1)
        assertTrue(plan.matches(RouteRequirement.FULL))
        assertFalse(plan.matches(RouteRequirement.SPLIT))
    }
}
