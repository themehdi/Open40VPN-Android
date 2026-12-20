// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.IOException
import java.net.ServerSocket
import java.net.InetAddress
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test

class GatewayLatencyTest {
    private val first = Endpoint("vpn.example.com", 1001)
    private val second = first.copy(port = 443)

    @Test fun parsesAndroidPingReplies() {
        assertEquals(1, pingMillis("64 bytes time<1 ms"))
        assertEquals(34, pingMillis("ttl=55 time=33.8 ms"))
        assertEquals(55, pingMillis("time=55,2 ms"))
        assertNull(pingMillis("100% packet loss, time 1000ms"))
    }

    @Test fun echoSharedAcrossPortsSkipsTcp() = runBlocking {
        var calls = 0
        val results = checkGateways(listOf(first, second, first), { calls++; 40 }, { error("Unexpected TCP") })
        assertEquals(1, calls)
        assertEquals(listOf(Latency(40, "Ping"), Latency(40, "Ping")), results.values.toList())
        assertEquals(40, results.lowestMillis())
    }

    @Test fun fallbackUsesConfiguredPortsAndKeepsOrder() = runBlocking {
        val off = Endpoint("offline.example.com", 443)
        val list = listOf(off, first, second)
        val results = checkGateways(list, { throw IOException() }) {
            if (it == off) throw IOException()
            if (it.port == 443) 20 else 140
        }
        assertEquals(list, results.keys.toList())
        assertNull(results[off])
        assertEquals(Latency(140, "TCP"), results[first])
        assertEquals(20, results.lowestMillis())
    }

    @Test fun missingResponsesHaveNoWinner() = runBlocking {
        assertNull(checkGateways(listOf(first), { null }, { null }).lowestMillis())
    }

    @Test fun actualLoopbackConnectSendsNoBytes() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 2000
            val local = Endpoint("127.0.0.1", server.localPort)
            val result = checkGateways(listOf(local), { null })
            assertEquals("TCP", result[local]?.method)
            server.accept().use {
                it.soTimeout = 2000
                assertEquals(-1, it.getInputStream().read())
            }
        }
    }

    @Test fun closingPickerCancelsBeforeFallback() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val job = launch {
            checkGateways(listOf(first), { started.complete(Unit); awaitCancellation() }, { error("Unexpected TCP") })
        }
        withTimeout(3000) { started.await() }
        job.cancelAndJoin()
        assertTrue(job.isCancelled)
    }

    @Test fun latencyColorsHaveConsistentBoundaries() {
        assertEquals(listOf(0,1,1,2,2,3), listOf(50,51,100,101,200,201).map { Latency(it,"Ping").band })
    }
}
