// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class TunnelPolicyTest {
    @Test fun ratesAccountForElapsedTimeAndCounterReset() {
        assertEquals(2000L to 400L, trafficRate(100L to 50L, 3100L to 650L, 1500))
        assertEquals(0L to 0L, trafficRate(300L to 100L, 0L to 0L, 1000))
    }
    private fun ip(text: String) = InetAddress.getByName(text)

    @Test fun automaticIdentityUsesOnlyVerifiedAddressOrOriginalHost() {
        val host = "gateway.example"
        assertEquals("192.0.2.10", automaticPeer(host, "192.0.2.10"))
        for (address in listOf(null, "127.0.0.1", "0.0.0.0")) {
            assertEquals(host, automaticPeer(host, address))
        }
    }

    @Test fun fullCoverageRequiresBothHalvesDespiteOverlap() {
        val plan = TunnelPolicy()
        plan.route(ip("0.0.0.0"), 1)
        plan.route(ip("0.0.0.0"), 1)
        plan.route(ip("192.0.2.1"), 32)
        plan.route(ip("192.0.0.0"), 2)
        assertEquals("Split tunnel (IPv4)", plan.routingMode())
        plan.route(ip("128.0.0.0"), 2)
        assertEquals("Full tunnel (IPv4)", plan.routingMode())
    }

    @Test fun classificationIsIndependentPerFamilyAndPerConnection() {
        val plan = TunnelPolicy()
        plan.route(ip("0.0.0.0"), 0)
        assertEquals("Full tunnel (IPv4)", plan.routingMode())
        plan.route(ip("::"), 1)
        assertEquals("IPv4 Full • IPv6 Split", plan.routingMode())
        plan.route(ip("8000::"), 1)
        assertEquals("IPv4 Full • IPv6 Full", plan.routingMode())
        val next = TunnelPolicy()
        next.route(ip("10.0.0.0"), 8)
        assertEquals("Split tunnel (IPv4)", next.routingMode())
    }

    @Test fun splitTunnelRequiresInRangeDns() {
        val plan = TunnelPolicy()
        plan.address(ip("10.0.0.1"))
        plan.route(ip("10.0.0.0"), 17)
        assertFalse(plan.ready())
        plan.dns(ip("10.0.127.255"))
        assertTrue(plan.ready())
        plan.dns(ip("10.0.128.1"))
        assertFalse(plan.ready())
    }

    @Test fun dualStackRequiresMatchingAddressAndRouteFamilies() {
        val plan = TunnelPolicy()
        plan.route(ip("0.0.0.0"), 0)
        plan.dns(ip("10.1.0.1"))
        assertFalse(plan.ready())
        plan.address(ip("192.0.2.1"))
        assertTrue(plan.ready())
        plan.dns(ip("2001:db8::1"))
        assertFalse(plan.ready())
        plan.route(ip("2001:db8::"), 64)
        assertFalse(plan.ready())
        plan.address(ip("2001:db8::2"))
        assertTrue(plan.ready())
    }
}
