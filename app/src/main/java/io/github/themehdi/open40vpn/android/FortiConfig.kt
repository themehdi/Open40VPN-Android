// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.StringReader
import java.net.InetAddress
import javax.xml.parsers.SAXParserFactory
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.helpers.DefaultHandler

internal class FortiConfig {
    var assigned: InetAddress? = null
        private set
    val routes = linkedSetOf<Pair<InetAddress, Int>>()
    val dns = linkedSetOf<InetAddress>()

    private fun ipv4(text: String): InetAddress {
        val parts = text.split('.')
        require(parts.size == 4)
        return InetAddress.getByAddress(ByteArray(4) { i ->
            val number = parts[i].toInt()
            require(number in 0..255 && number.toString() == parts[i])
            number.toByte()
        })
    }

    fun parse(xml: String): FortiConfig {
        require(xml.length <= 524288 && '\u0000' !in xml &&
            !Regex("<!\\s*(DOCTYPE|ENTITY)", RegexOption.IGNORE_CASE).containsMatchIn(xml))
        var split = false
        var inside = false
        var depth = 0
        val parser = SAXParserFactory.newInstance().newSAXParser()
        parser.parse(InputSource(StringReader(xml)), object : DefaultHandler() {
            override fun resolveEntity(publicId: String?, systemId: String?) = throw IllegalArgumentException()
            override fun startElement(uri: String?, local: String?, name: String, attrs: Attributes) {
                require(++depth < 40)
                when (name) {
                    "assigned-addr" -> attrs.getValue("ipv4")?.let { assigned = ipv4(it) }
                    "dns" -> attrs.getValue("ip")?.let {
                        if (it != "0.0.0.0" && ':' !in it) dns.add(ipv4(it))
                    }
                    "split-tunnel-info" -> {
                        require(!inside && attrs.getValue("negate") !in listOf("1", "true"))
                        split = true
                        inside = true
                    }
                    "addr" -> if (inside) {
                        require(routes.size < 1024)
                        val ip = ipv4(requireNotNull(attrs.getValue("ip")))
                        val mask = ipv4(requireNotNull(attrs.getValue("mask"))).address
                        val bits = mask.fold(0) { n, b -> (n shl 8) or (b.toInt() and 255) }
                        val length = Integer.bitCount(bits)
                        require(bits == if (length == 0) 0 else (-1 shl (32 - length)))
                        val network = ip.address
                        for (i in 0..3) network[i] = (network[i].toInt() and mask[i].toInt()).toByte()
                        routes += InetAddress.getByAddress(network) to length
                    }
                    else -> require(!name.startsWith("split-tunnel") && !inside)
                }
            }
            override fun endElement(uri: String?, local: String?, name: String) {
                if (name == "split-tunnel-info") inside = false
                depth--
            }
        })
        val address = requireNotNull(assigned)
        require(!address.isAnyLocalAddress && !address.isMulticastAddress && !address.isLoopbackAddress)
        if (!split) routes += ipv4("0.0.0.0") to 0
        require(routes.isNotEmpty() && dns.size <= 8)
        return this
    }
}
