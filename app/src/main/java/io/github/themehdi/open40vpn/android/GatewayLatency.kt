// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.math.roundToInt
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

internal data class Endpoint(val host: String, val port: Int)
internal fun GatewayProfile.endpoint() = Endpoint(host, samlPort)
internal data class Latency(val ms: Int, val method: String) {
    val band get() = when {
        ms <= 50 -> 0
        ms <= 100 -> 1
        ms <= 200 -> 2
        else -> 3
    }
}

private val reply = Regex("""\btime[=<]\s*(\d+(?:[.,]\d+)?)\s*ms\b""")
internal fun pingMillis(line: String): Int? = reply.find(line)?.groupValues?.get(1)
    ?.replace(',', '.')?.toDoubleOrNull()?.roundToInt()?.coerceAtLeast(1)

private suspend fun ping(host: String): Int? = suspendCancellableCoroutine { result ->
    val process = ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-W", "1", "-w", "2", host)
        .redirectErrorStream(true).start()
    result.invokeOnCancellation { process.destroyForcibly() }
    try {
        val ok = process.waitFor(2500, TimeUnit.MILLISECONDS) && process.exitValue() == 0
        result.resume(if (ok) process.inputStream.bufferedReader().use { pingMillis(it.readText()) } else null)
    } finally {
        process.destroyForcibly()
        process.inputStream.close()
        process.outputStream.close()
        process.errorStream.close()
    }
}

// Exclude DNS resolution from the TCP timing. Never send application data.
internal suspend fun tcpMillis(endpoint: Endpoint): Int? {
    val address = InetSocketAddress(endpoint.host, endpoint.port)
    if (address.isUnresolved) return null
    currentCoroutineContext().ensureActive()
    return suspendCancellableCoroutine { result ->
        Socket(Proxy.NO_PROXY).use { socket ->
            result.invokeOnCancellation { runCatching { socket.close() } }
            val start = System.nanoTime()
            socket.connect(address, 1500)
            result.resume(((System.nanoTime() - start) / 1e6).roundToInt().coerceAtLeast(1))
        }
    }
}

private suspend fun measure(block: suspend () -> Int?): Int? = try {
    block()
} catch (_: IOException) {
    null
} catch (_: SecurityException) {
    null
}

private val slots = Semaphore(4)
internal suspend fun checkGateways(
    endpoints: List<Endpoint>,
    echo: suspend (String) -> Int? = ::ping,
    tcp: suspend (Endpoint) -> Int? = ::tcpMillis
): Map<Endpoint, Latency?> = withContext(Dispatchers.IO) {
    val hosts = endpoints.map { it.host }.distinct().associateWith { host ->
        async { slots.withPermit { measure { echo(host) } } }
    }
    endpoints.distinct().map { endpoint ->
        async {
            val latency = hosts.getValue(endpoint.host).await()?.let { Latency(it, "Ping") }
                ?: slots.withPermit {
                    ensureActive()
                    measure { tcp(endpoint) }?.let { Latency(it, "TCP") }
                }
            endpoint to latency
        }
    }.awaitAll().toMap()
}

internal fun Map<Endpoint, Latency?>.lowestMillis() = values.mapNotNull { it?.ms }.minOrNull()
