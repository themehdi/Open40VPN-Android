// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import org.junit.Assert.*
import org.junit.Test

class VpnXmlTest {
    // Generated using Linux xml_psk.encrypt_psk with synthetic inputs.
    private val envelope = "ENC40:v2:password:rJ_o8ds_UkjkxhMOR10-_pN6tdWOtWVLavqnfdB92F7A6RhxYPQ0CImlWzV1Fy8LiwcLOq3OaoxvfjBFgfw="
    private val connection = """
        <connection><name>Test</name><ike_settings>
        <version>2</version><sso_enabled>1</sso_enabled><mode_config>1</mode_config>
        <authentication_method>Preshared Key</authentication_method>
        <server>vpn.example.org</server><localid>lab-group-z</localid><ike_saml_port>1001</ike_saml_port>
        <auth_data><preshared_key>$envelope</preshared_key></auth_data>
        <proposals><proposal>AES256|SHA256</proposal></proposals><dhgroup>20</dhgroup>
        </ike_settings><ipsec_settings><pfs>1</pfs><dhgroup>14</dhgroup>
        <proposals><proposal>AES256|SHA256</proposal></proposals></ipsec_settings></connection>
    """.trimIndent()
    private fun document(body: String) = "<vpn><ipsecvpn><connections>$body</connections></ipsecvpn></vpn>"
    private fun parse(body: String) = VpnXml.read(document(body).byteInputStream())

    @Test fun linuxProtectedProfile() {
        val item = parse(connection).single()
        assertEquals("vpn.example.org", item.gateway.host)
        assertEquals(1001, item.gateway.samlPort)
        assertEquals("lab-group-z", item.localId)
        assertEquals("aes256-sha256-prfsha256-ecp384", item.proposals.ike)
        assertEquals("aes256-sha256-modp2048", item.proposals.esp)
        val psk = XmlKey.unlock(item.encryptedKey!!, "synthetic-password".toCharArray())
        assertArrayEquals("synthetic-test-psk".toCharArray(), psk)
        psk.fill('\u0000')
    }

    @Test fun wrongPasswordFailsAuthentication() {
        assertThrows(java.security.GeneralSecurityException::class.java) {
            XmlKey.unlock(envelope, "different-password".toCharArray())
        }
    }

    @Test fun utf16MultipleConnectionsAndNoVendorKeyReuse() {
        val body = listOf("plain", "Enc opaque").joinToString("") { connection.replace(envelope, it) }
        val items = VpnXml.read(document(body).toByteArray(Charsets.UTF_16).inputStream())
        assertEquals(2, items.size)
        assertTrue(items.all { it.encryptedKey == null })
    }

    @Test fun differentGroupsAndPfsOff() {
        val item = parse(connection.replace(">20<", ">20,21<").replace("<pfs>1", "<pfs>0")).single()
        assertEquals("aes256-sha256-prfsha256-ecp384-ecp521", item.proposals.ike)
        assertEquals("aes256-sha256", item.proposals.esp)
    }

    @Test fun rejectAmbiguousAndUnsupportedFields() {
        for (input in listOf(
            connection.replace("<server>", "<server>vpn.invalid</server><server>"),
            connection.replace("AES256|SHA256", "AES256|UNKNOWN"),
            connection.replace("ENC40:v2:", "ENC40:v1:"),
            connection.replace("<version>2", "<version>1"),
            connection.replace("<localid>", "<localid><nested/>")
        )) assertThrows(Exception::class.java) { parse(input) }
    }

    @Test fun noDtdOrEntityResolution() {
        assertThrows(IllegalArgumentException::class.java) {
            VpnXml.read(("<!DOCTYPE vpn>" + document(connection)).byteInputStream())
        }
    }

    @Test fun multiplePairsRemainSeparateAndOrdered() {
        val extra = "<proposal>AES192|SHA384</proposal><proposal>AES128|SHA1</proposal>"
        val item = parse(connection.replace("</proposals>", "$extra</proposals>")).single()
        assertEquals("aes256-sha256-prfsha256-ecp384,aes192-sha384-prfsha384-ecp384,aes128-sha1-prfsha1-ecp384", item.proposals.ike)
        assertEquals("aes256-sha256-modp2048,aes192-sha384-modp2048,aes128-sha1-modp2048", item.proposals.esp)
    }

    @Test fun skippedConnectionsNeverReusePreviousFields() {
        val bad = connection.replace("<version>2", "<version>1")
        val duplicate = connection.replace("<server>", "<server>other.example</server><server>")
        val batch = VpnXml.readBatch(document(bad + connection + duplicate).byteInputStream())
        assertEquals(listOf(1, 3), batch.skipped)
        assertEquals(1, batch.profiles.size)
    }

    @Test fun tenProtectedProfilesRequirePasswordAndReleaseKeysOnClose() {
        val profiles = parse((1..10).joinToString("") {
            connection.replace("<name>Test", "<name>Lab $it").replace("vpn.example.org", "test$it.example")
        })
        val batch = XmlBatch(profiles, emptyList())
        val wrong = "incorrect".toCharArray()
        assertThrows(java.security.GeneralSecurityException::class.java) {
            ImportedProfiles.open(batch, wrong)
        }
        assertTrue(wrong.all { it.code == 0 })
        val password = "synthetic-password".toCharArray()
        val progress = mutableListOf<Int>()
        val opened = ImportedProfiles.open(batch, password) { progress.add(it) }
        assertTrue(password.all { it.code == 0 })
        assertEquals((1..10).toList(), progress)
        opened.use {
            for (profile in profiles) {
                lateinit var borrowed: CharArray
                it.useKey(profile) { key ->
                    borrowed = key
                    assertArrayEquals("synthetic-test-psk".toCharArray(), key)
                }
                assertTrue(borrowed.all { c -> c.code == 0 })
            }
        }
        assertThrows(NoSuchElementException::class.java) { opened.useKey(profiles.first()) {} }
    }

    @Test fun damagedLaterKeyAbortsWholeImport() {
        val other = connection.replace(envelope, XmlKey.PREFIX + "damaged")
        val password = "synthetic-password".toCharArray()
        assertThrows(IllegalArgumentException::class.java) {
            ImportedProfiles.open(XmlBatch(parse(connection + other), emptyList()), password)
        }
        assertTrue(password.all { it.code == 0 })
    }
}
