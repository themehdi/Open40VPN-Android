// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import org.junit.Assert.*
import org.junit.Test

class IkeRequestTest {
    @Test fun fixedProposalsAreDefaultAndAutomaticRemainsSelectable() {
        IkeRequest("vpn.example", "uid", "token".toCharArray()).use {
            assertEquals("aes256-sha256-prfsha256-ecp384", it.proposals.ike)
            assertEquals("aes256-sha256-modp2048", it.proposals.esp)
        }
        IkeRequest("vpn.example", "uid", "token".toCharArray(), proposals = ProposalProfile.AUTOMATIC).use {
            assertNull(it.proposals.ike)
            assertNull(it.proposals.esp)
        }
    }

    @Test fun localIdDoesNotReplaceBootstrapUidOrExpectedPeer() {
        val uid = "a".repeat(32)
        IkeRequest("vpn.example", uid, "token".toCharArray(), "peer.example", "lab-group-z").use {
            assertEquals("lab-group-z", it.localId)
            assertEquals(uid, it.uid)
            assertEquals("peer.example", it.peer)
        }
    }

    @Test fun localIdAllowsOmissionAndRejectsSelectors() {
        assertTrue(IkeRequest.validLocalId(""))
        assertTrue(IkeRequest.validLocalId("Split_East.2"))
        for (value in listOf("%any", "*", "0.0.0.0", "east\nwest", "x".repeat(254))) {
            assertFalse(IkeRequest.validLocalId(value))
        }
    }

    @Test fun usesIndependentCopiesAndWipesBothOnNativeFailure() {
        val token = "0123456789abcdef0123456789abcdef".toCharArray()
        val psk = "demo-key".toCharArray()
        val request = IkeRequest("vpn.example", "uid", token)
        request.configure(psk)
        psk.fill('x')
        token.fill('x')
        lateinit var password: ByteArray
        lateinit var key: ByteArray
        assertThrows(IllegalArgumentException::class.java) {
            request.consume { t, k ->
                password = t
                key = k
                assertEquals("0123456789abcdef0123456789abcdef", t.decodeToString())
                assertEquals("demo-key", k.decodeToString())
                throw IllegalArgumentException()
            }
        }
        assertArrayEquals(ByteArray(32), password)
        assertArrayEquals(ByteArray(8), key)
        assertThrows(IllegalStateException::class.java) { request.consume { _, _ -> true } }
    }

    @Test fun cancellationPreventsHandoff() {
        val request = IkeRequest("vpn.example", "uid", "abc".toCharArray())
        request.close()
        request.close()
        assertThrows(IllegalStateException::class.java) { request.configure("abc".toCharArray()) }
    }

    @Test fun emptyPskCannotStartIke() {
        IkeRequest("vpn.example", "uid", "abc".toCharArray()).use {
            assertThrows(IllegalArgumentException::class.java) { it.configure(charArrayOf()) }
            assertThrows(IllegalStateException::class.java) { it.consume { _, _ -> true } }
        }
    }
}
