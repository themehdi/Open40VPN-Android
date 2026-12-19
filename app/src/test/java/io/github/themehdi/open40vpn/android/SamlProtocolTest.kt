// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic values only; protocol fixtures based on the Open40VPN Linux tests.
package io.github.themehdi.open40vpn.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SamlProtocolTest {
    private val profile = GatewayProfile.parse("vpn.example.com", "1001")
    private val uid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val token = "cafebabefacefeedcafebabefacefeed"
    private val startQuery = "0123456789abcdef"
    private val origin = "https://vpn.example.com:1001"
    private fun html(url: String) = """<script>window.location="$url"</script>"""

    @Test fun generatesRandomUid() {
        val first = SamlProtocol.newUid()
        assertTrue(first.matches(Regex("[0-9a-f]{32}")))
        assertNotEquals(first, SamlProtocol.newUid())
    }

    @Test fun constructsBootstrapRequest() {
        val request = SamlProtocol.bootstrapRequest(profile, uid, 49152)
        assertEquals("$origin/saml_login?", request.url.toString())
        assertEquals("UID=$uid&REDIRECT_PORT=49152", request.formBody)
        assertEquals("application/x-www-form-urlencoded", request.contentType)
        assertFalse(request.toString().contains(uid))
    }

    @Test fun rejectsInvalidUidAndCallbackPort() {
        assertThrows(SamlProtocolException::class.java) {
            SamlProtocol.bootstrapRequest(profile, "short", 49152)
        }
        assertThrows(SamlProtocolException::class.java) {
            SamlProtocol.bootstrapRequest(profile, uid, 0)
        }
        assertThrows(SamlProtocolException::class.java) {
            SamlProtocol.bootstrapRequest(profile, uid, 65536)
        }
    }

    @Test fun acceptsOnlyExpectedStartUrl() {
        val start = SamlProtocol.parseStartUrl(html("$origin/saml?$startQuery"), profile)
        assertEquals("$origin/saml?$startQuery", start.url.toString())
        assertFalse(start.toString().contains(startQuery))
    }

    @Test fun rejectsUnsafeStartUrls() {
        listOf(
            "http://vpn.example.com:1001/saml?$startQuery",
            "https://evil.example:1001/saml?$startQuery",
            "https://vpn.example.com.evil.example:1001/saml?$startQuery",
            "https://vpn.example.com:443/saml?$startQuery",
            "https://vpn.example.com/saml?$startQuery",
            "https://evil.example@vpn.example.com:1001/saml?$startQuery",
            "$origin/saml?$startQuery#fragment",
            "$origin/%73aml?$startQuery",
            "$origin/saml?tokenid=$token",
            "$origin/saml?$startQuery&extra=1",
            "$origin/saml?xyz",
            "$origin/other?$startQuery"
        ).forEach { url ->
            val error = assertThrows(SamlProtocolException::class.java) {
                SamlProtocol.parseStartUrl(html(url), profile)
            }
            assertFalse(error.message.orEmpty().contains(token))
        }
    }

    @Test fun rejectsMissingAmbiguousAndOversizedStartHtml() {
        listOf(
            "<html></html>",
            html("$origin/saml?$startQuery") + html("$origin/saml?$startQuery"),
            "X".repeat(256 * 1024 + 1)
        ).forEach { input ->
            assertThrows(SamlProtocolException::class.java) {
                SamlProtocol.parseStartUrl(input, profile)
            }
        }
    }

    @Test fun parsesCallbackAndDropsSecretReferences() {
        val credentials = SamlProtocol.parseCallbackTarget("/?tokenid=$token&username=test%40example.com")
        assertEquals(token, credentials.token)
        assertEquals("test@example.com", credentials.username)
        assertFalse(credentials.toString().contains(token))
        assertFalse(credentials.toString().contains("example.com"))
        credentials.close()
        assertEquals("", credentials.token)
        assertEquals("", credentials.username)
    }

    @Test fun acceptsOptionalUsernameAndFormEncoding() {
        assertEquals("", SamlProtocol.parseCallbackTarget("/?tokenid=$token").username)
        assertEquals("a b+c", SamlProtocol.parseCallbackTarget(
            "/?tokenid=$token&username=a+b%2Bc"
        ).username)
        assertEquals("é", SamlProtocol.parseCallbackTarget(
            "/?tokenid=$token&username=%C3%A9"
        ).username)
    }

    @Test fun rejectsMalformedCallbacksWithoutExposingToken() {
        listOf(
            "/?username=x",
            "/?tokenid=bad",
            "/?tokenid=$token&tokenid=$token",
            "/?tokenid=$token&%74okenid=$token",
            "/?tokenid=$token&username=x&username=y",
            "/?tokenid=$token&unexpected=x",
            "/?tokenid=$token&username=%00",
            "/?tokenid=$token&username=%7F",
            "/?tokenid=$token&username=%C3%28",
            "/?tokenid=$token&username=%ZZ",
            "/?tokenid=$token&username=${"a".repeat(257)}",
            "/?tokenid=$token&",
            "/other?tokenid=$token",
            "//evil.example/?tokenid=$token",
            "///?tokenid=$token",
            "http://127.0.0.1/?tokenid=$token",
            "/?tokenid=$token#fragment",
            "/?tokenid=$token&username=${"a".repeat(4096)}"
        ).forEach { target ->
            val error = assertThrows(SamlProtocolException::class.java) {
                SamlProtocol.parseCallbackTarget(target)
            }
            assertFalse(error.message.orEmpty().contains(token))
        }
    }
}
