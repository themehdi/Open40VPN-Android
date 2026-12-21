// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class MobileGatewayTest {
    private fun ip(s: String) = InetAddress.getByName(s)
    private val mobile = MobileGateway(null)

    @Test fun recognizesWellKnownNat64WithoutCarrierPrefix() {
        assertEquals("192.0.2.1", mobile.translatedPeer(ip("64:ff9b::c000:201")))
    }

    @Test fun acceptsOnlyMatchingCarrierPrefix() {
        val carrier = MobileGateway(ip("2001:db8:aa::"))
        assertEquals("192.0.2.6", carrier.translatedPeer(ip("2001:db8:aa::c000:206")))
        assertNull(carrier.translatedPeer(ip("2001:db8:bb::c000:206")))
        assertNull(mobile.translatedPeer(ip("2001:db8:aa::c000:206")))
    }

    @Test fun rejectsUnsafeEmbeddedAddressesAndUnrelatedIpv6() {
        for (address in listOf("64:ff9b::7f00:1", "64:ff9b::", "64:ff9b::a9fe:1", "64:ff9b::e000:1",
            "64:ff9b:1::c000:201", "::1", "192.0.2.1")) {
            assertNull(mobile.translatedPeer(ip(address)))
        }
    }
}
