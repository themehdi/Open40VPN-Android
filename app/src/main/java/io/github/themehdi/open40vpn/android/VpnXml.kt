// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import java.io.InputStream
import java.io.StringReader
import java.nio.ByteBuffer
import javax.xml.parsers.SAXParserFactory
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.helpers.DefaultHandler

internal class XmlProfile(
    val name: String, val gateway: GatewayProfile, val localId: String,
    val proposals: ProposalProfile, val encryptedKey: String?,
    val responder: String = "",
    val sealedKey: ByteArray? = null,
    val options: ProfileOptions = ProfileOptions(),
    // null denotes IKEv2. Empty string denotes the default SSL realm.
    val sslRealm: String? = null,
    val passwordLogin: Boolean = false,
    val sealedLogin: ByteArray? = null
) {
    init {
        require(sealedLogin == null || (passwordLogin && sealedLogin.size in 29..8192))
        require(!passwordLogin || sslRealm != null)
        if (sslRealm != null) {
            require(sslRealm.matches(Regex("[A-Za-z0-9_.-]{0,128}")))
            require(sealedKey == null && encryptedKey == null && responder.isEmpty() && localId.isEmpty())
        }
    }
}

/** Read only the supported IKEv2 SAML fields. Never execute XML scripts or load XML URLs. */
internal class XmlBatch(val profiles: List<XmlProfile>, val skipped: List<Int>)

internal object VpnXml {
    private const val LIMIT = 8 * 1024 * 1024

    fun read(input: InputStream): List<XmlProfile> = readBatch(input).profiles

    fun readBatch(input: InputStream): XmlBatch {
        val skipped = mutableListOf<Int>()
        var index = 0
        var invalid = false
        val rows = mutableMapOf<String, MutableList<String>>()
        val bytes = input.readBytesBounded()
        val charset = when {
            bytes.size >= 2 && bytes[0] == 0xff.toByte() && bytes[1] == 0xfe.toByte() -> Charsets.UTF_16
            bytes.size >= 2 && bytes[0] == 0xfe.toByte() && bytes[1] == 0xff.toByte() -> Charsets.UTF_16
            else -> Charsets.UTF_8
        }
        val xml = charset.newDecoder().decode(ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")
        require('\u0000' !in xml && !Regex("<!\\s*(DOCTYPE|ENTITY)", RegexOption.IGNORE_CASE).containsMatchIn(xml))
        val profiles = mutableListOf<XmlProfile>()
        val path = mutableListOf<String>()
        var connection = ""
        var fields = mutableMapOf<String, String>()
        var nodes = 0
        val text = StringBuilder()
        val handler = object : DefaultHandler() {
            override fun resolveEntity(publicId: String?, systemId: String?): InputSource = error("External XML")
            override fun startElement(uri: String?, local: String?, tag: String, attrs: Attributes) {
                require(++nodes <= 100000 && path.size < 40)
                if (path.isEmpty()) {
                    connection = when (tag) {
                        "forticlient_configuration" -> "forticlient_configuration/vpn/ipsecvpn"
                        "vpn" -> "vpn/ipsecvpn"
                        "ipsecvpn" -> "ipsecvpn"
                        else -> error("Unsupported XML")
                    } + "/connections/connection"
                }
                path.add(tag)
                val full = path.joinToString("/")
                if (full == connection) {
                    require(++index <= 200)
                    invalid = false
                    rows.clear()
                    fields = mutableMapOf()
                }
                if (full.startsWith("$connection/")) {
                    val key = full.removePrefix("$connection/")
                    if (key.substringBeforeLast('/', "") in scalar) invalid = true
                    if (key in scalar || key in containers) {
                        if (!key.endsWith("/proposals/proposal") && fields.put(key, "") != null) invalid = true
                        if (key == PSK && attrs.length != 0) invalid = true
                    }
                }
                text.setLength(0)
            }

            override fun characters(ch: CharArray, start: Int, length: Int) {
                if (text.length < 6001) text.append(ch, start, minOf(length, 6001 - text.length))
            }

            override fun endElement(uri: String?, local: String?, tag: String) {
                val full = path.joinToString("/")
                if (full == connection) {
                    try {
                        require(!invalid)
                        rows.forEach { (key, values) -> fields[key] = values.joinToString(",") }
                        profiles += parse(fields)
                    } catch (_: RuntimeException) {
                        skipped += index
                    }
                }
                if (full.startsWith("$connection/")) {
                    val key = full.removePrefix("$connection/")
                    if (key in scalar) {
                        if (text.length > 6000) invalid = true
                        val value = text.toString().trim()
                        if (key.endsWith("/proposals/proposal")) {
                            val values = rows.getOrPut(key) { mutableListOf() }
                            if (values.size >= 32 || value.length > 32 || ',' in value) invalid = true
                            else values.add(value)
                        } else if (key != PSK || value.startsWith("ENC40:")) fields[key] = value
                    }
                }
                path.removeAt(path.lastIndex)
            }
        }
        SAXParserFactory.newInstance().newSAXParser().parse(InputSource(StringReader(xml)), handler)
        require(profiles.isNotEmpty())
        return XmlBatch(profiles, skipped)
    }

    private fun InputStream.readBytesBounded(): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        while (true) {
            val count = read(chunk)
            if (count < 0) return out.toByteArray()
            require(count > 0 && out.size() + count <= LIMIT)
            out.write(chunk, 0, count)
        }
    }

    private const val PSK = "ike_settings/auth_data/preshared_key"
    private val containers = setOf("ike_settings", "ipsec_settings", "ike_settings/auth_data",
        "ike_settings/proposals", "ipsec_settings/proposals", "ipsec_settings/virtualip")
    private val scalar = setOf("name", PSK) +
        listOf("server", "version", "sso_enabled", "authentication_method", "mode_config", "transport_mode",
            "udp_port", "ike_saml_port", "localid", "dhgroup", "proposals/proposal").map { "ike_settings/$it" } +
        listOf("pfs", "dhgroup", "proposals/proposal", "virtualip/type").map { "ipsec_settings/$it" }

    private fun parse(fields: Map<String, String>): XmlProfile {
        fun ike(key: String, default: String = "") = fields["ike_settings/$key"] ?: default
        fun esp(key: String, default: String = "") = fields["ipsec_settings/$key"] ?: default
        require(ike("version") == "2" && ike("sso_enabled") == "1" && ike("mode_config") == "1")
        require(ike("authentication_method").equals("Preshared Key", true))
        require(ike("udp_port", "500") in listOf("0", "500") && ike("transport_mode", "0") == "0")
        require(esp("virtualip/type", "modeconfig").equals("modeconfig", true))
        val name = fields.getValue("name")
        require(name.length in 1..128 && name.none { it.isISOControl() })
        val host = GatewayProfile.parse(ike("server"), ike("ike_saml_port", "1001"))
        require(IkeRequest.validLocalId(ike("localid")))
        val pfs = when (esp("pfs")) {
            "1" -> esp("dhgroup")
            "0" -> null
            else -> error("Missing PFS")
        }
        val proposals = ProposalProfile.create(ike("proposals/proposal"), ike("dhgroup"),
            esp("proposals/proposal"), pfs)
        val envelope = fields[PSK]?.takeIf { it.isNotEmpty() }
        require(envelope == null || envelope.startsWith(XmlKey.PREFIX))
        return XmlProfile(name, host, ike("localid"), proposals, envelope)
    }
}
