// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Test

class ProfileCatalogTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val catalog = ProfileCatalog(key)
    private fun item(n: Int) = XmlProfile("Profile $n", GatewayProfile.parse("vpn$n.example", "10443"),
        "group-$n", ProposalProfile.create("AES128|SHA1,AES256|SHA256", "20", "AES256|SHA256", null), "test-envelope")

    @Test fun reopenMixedListWithoutXmlOrImportPassword() {
        val imported = (1..10).map { catalog.protect(item(it), "example-key-$it".toCharArray()) }
        val manual = XmlProfile("Manual", GatewayProfile.parse("manual.example", "443"),
            "", ProposalProfile.AUTOMATIC, null, "peer.example")
        val bytes = catalog.encode(imported + manual, 10)
        val second = ProfileCatalog(key)
        val (items, count) = second.decode(bytes)
        assertEquals(10, count)
        assertEquals(11, items.size)
        for ((index, profile) in items.take(count).withIndex()) {
            assertEquals(imported[index].proposals.ike, profile.proposals.ike)
            assertEquals(imported[index].proposals.esp, profile.proposals.esp)
            assertEquals(imported[index].gateway.host, profile.gateway.host)
            assertEquals(10443, profile.gateway.samlPort)
            assertNull(profile.encryptedKey)
            var temporary: CharArray? = null
            second.useKey(profile) {
                assertArrayEquals("example-key-${index+1}".toCharArray(), it)
                temporary = it
            }
            assertTrue(temporary!!.all { it == '\u0000' })
        }
        assertEquals(manual.responder, items.last().responder)
        assertNull(items.last().sealedKey)
        assertNull(items.last().proposals.ike)
        assertFalse(bytes.toString(Charsets.ISO_8859_1).contains("example-key"))
    }

    @Test fun manualKeySurvivesReopenAndCanBeForgotten() {
        val profile = catalog.protect(item(1), "sample-only".toCharArray())
        val restored = catalog.decode(catalog.encode(listOf(profile), 0)).first.single()
        catalog.useKey(restored) { assertArrayEquals("sample-only".toCharArray(), it) }
        assertNull(catalog.protect(restored).sealedKey)
    }

    @Test fun rejectsWrongKeyDamageAndUnconvertedEnvelopes() {
        val profile = catalog.protect(item(2), "dummy".toCharArray())
        val bytes = catalog.encode(listOf(profile), 1)
        val different = ProfileCatalog(KeyGenerator.getInstance("AES").generateKey())
        assertThrows(java.security.GeneralSecurityException::class.java) { different.decode(bytes) }
        bytes[12] = (bytes[12].toInt() xor 1).toByte()
        assertThrows(java.security.GeneralSecurityException::class.java) { catalog.decode(bytes) }
        assertThrows(IllegalArgumentException::class.java) { catalog.encode(listOf(item(1)), 1) }
    }
}
