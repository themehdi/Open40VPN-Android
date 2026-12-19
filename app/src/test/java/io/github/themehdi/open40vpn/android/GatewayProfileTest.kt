// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class GatewayProfileTest {
    @Test fun acceptsAndNormalizesHostname() {
        val profile = GatewayProfile.parse(" VPN.Example.COM ", "1001")
        assertEquals("vpn.example.com", profile.host)
        assertEquals(1001, profile.samlPort)
    }

    @Test fun acceptsIpv4() {
        assertEquals("192.0.2.1", GatewayProfile.parse("192.0.2.1", "443").host)
    }

    @Test fun rejectsUrlsAndInvalidHosts() {
        listOf(
            "", "https://vpn.example.com", "vpn.example.com:1001",
            "user@vpn.example.com", "vpn.example.com/path", "vpn.example.com?param",
            "vpn..example.com", "-vpn.example.com", "vpn_.example.com",
            "vpn.example.com#fragment", "vpn.example.com\nsecond",
            "127.1", "999.1.2.3", "192.000.2.1", "2001:db8::1"
        ).forEach { host ->
            assertThrows(IllegalArgumentException::class.java) {
                GatewayProfile.parse(host, "1001")
            }
        }
    }

    @Test fun rejectsInvalidPorts() {
        listOf("", "0", "65536", "-1", "abc", "999999999999999", "+1001").forEach {
            assertThrows(IllegalArgumentException::class.java) {
                GatewayProfile.parse("vpn.example.com", it)
            }
        }
    }
}
