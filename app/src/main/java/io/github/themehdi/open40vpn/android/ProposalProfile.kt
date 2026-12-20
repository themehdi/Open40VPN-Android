// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

/** Only allow validated algorithms to reach the native settings API. */
internal class ProposalProfile private constructor(
    val label: String, val ike: String?, val esp: String?, val description: String,
    val inputs: List<String> = emptyList()
) {
    companion object {
        private val groups = mapOf(
            "14" to "modp2048", "15" to "modp3072", "16" to "modp4096",
            "19" to "ecp256", "20" to "ecp384", "21" to "ecp521"
        )

        fun create(phase1: String, dh: String, phase2: String, pfs: String?,
                   label: String = "XML"): ProposalProfile {
            fun suite(pair: String, ids: String?, ike: Boolean): String {
                val value = pair.lowercase()
                require(value.matches(Regex("aes(128|192|256)\\|sha(1|256|384|512)")))
                val hash = value.substringAfter('|')
                val base = value.replace('|', '-') + if (ike) "-prf$hash" else ""
                if (ids == null) return base
                require(ids.length <= 100)
                val methods = ids.split(Regex("[ ,;]+")).distinct().map { groups.getValue(it) }
                return base + "-" + methods.joinToString("-")
            }
            fun ordered(pairs: String, ids: String?, ike: Boolean) =
                pairs.split(",").distinct().joinToString(",") { suite(it, ids, ike) }
            return ProposalProfile(label, ordered(phase1, dh, true), ordered(phase2, pfs, false),
                "Phase 1   ${phase1.uppercase().replace("|", " / ")} / DH $dh\n" +
                "Phase 2   ${phase2.uppercase().replace("|", " / ")} / PFS ${pfs ?: "off"}",
                listOf(phase1, dh, phase2, pfs.orEmpty()))
        }

        val AES256_SHA256 = create("AES256|SHA256", "20", "AES256|SHA256", "14", "AES-256 / SHA-256")
        val AUTOMATIC = ProposalProfile("Automatic", null, null, "Use automatic proposals.")
        val entries = listOf(AES256_SHA256, AUTOMATIC)
    }
}
