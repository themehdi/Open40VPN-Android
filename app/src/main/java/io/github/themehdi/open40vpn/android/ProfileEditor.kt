// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import android.text.InputType
import android.widget.EditText
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

private val fill = Modifier.fillMaxWidth()

@Composable private fun Field(label: String, value: String, numeric: Boolean = false, change: (String) -> Unit) {
    OutlinedTextField(value, { if (!numeric || it.all { c -> c in '0'..'9' }) change(it.take(253)) },
        label = { Text(label) }, modifier = fill, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = if (numeric) KeyboardType.Number else KeyboardType.Ascii))
}

@Composable private fun Toggle(label: String, checked: Boolean, change: (Boolean) -> Unit) {
    Row(fill, verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f))
        Switch(checked, change)
    }
}

@Composable private fun Choose(value: String, choices: List<String>, modifier: Modifier, pick: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box(modifier) {
        OutlinedButton(onClick = { open = true }, modifier = fill, contentPadding = PaddingValues(6.dp)) {
            Text("$value ▾")
        }
        DropdownMenu(open, { open = false }) {
            choices.forEach { option ->
                DropdownMenuItem(text = { Text(option) }, onClick = { open = false; pick(option) })
            }
        }
    }
}

@Composable private fun Section(title: String, body: @Composable () -> Unit) {
    var open by remember { mutableStateOf(false) }
    OutlinedButton(onClick = { open = !open }, modifier = fill) {
        Text(title, Modifier.weight(1f))
        Text(if (open) "−" else "+")
    }
    if (open) body()
}

private class Phase(pairs: String, ids: String) {
    val suites = mutableStateListOf<String>().apply { addAll(pairs.uppercase().split(',').distinct()) }
    val groups = mutableStateListOf<String>().apply {
        addAll(ids.split(Regex("[ ,;]+")).filter { it.isNotEmpty() }.distinct())
    }
    var pfs by mutableStateOf(ids.isNotEmpty())
    fun ids() = groups.joinToString(",")
    fun pairs() = suites.joinToString(",")
}

@Composable private fun Proposals(phase: Phase, esp: Boolean) {
    Text("Encryption / integrity • first choice at the top")
    phase.suites.forEachIndexed { i, pair ->
        val aes = pair.substringBefore('|')
        val hash = pair.substringAfter('|')
        Row(fill, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Choose(aes, listOf("AES128","AES192","AES256"), Modifier.weight(1f)) { phase.suites[i] = "$it|$hash" }
            Choose(hash, listOf("SHA256","SHA384","SHA512","SHA1"), Modifier.weight(1f)) { phase.suites[i] = "$aes|$it" }
            IconButton(enabled = i > 0, onClick = {
                val moved = phase.suites.removeAt(i)
                phase.suites.add(i - 1, moved)
            }) { Text("↑") }
            IconButton(enabled = phase.suites.size > 1, onClick = { phase.suites.removeAt(i) }) { Text("×") }
        }
    }
    TextButton(enabled = phase.suites.size < 12, onClick = {
        phase.suites.add("AES256|SHA256")
    }) { Text("+ Add proposal") }
    if (phase.suites.any { it.endsWith("|SHA1") }) Text("SHA1 is for legacy compatibility. Prefer SHA256 or stronger.")
    if (esp) Toggle("Perfect forward secrecy (PFS)", phase.pfs) {
        phase.pfs = it
        if (it && phase.groups.isEmpty()) phase.groups.add("14")
    }
    if (!esp || phase.pfs) {
        Text("DH groups • ${phase.ids().ifEmpty { "select at least one" }}")
        listOf("14","15","16","19","20","21").chunked(3).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                row.forEach { id ->
                    FilterChip(selected = id in phase.groups, onClick = {
                        if (!phase.groups.remove(id)) phase.groups.add(id)
                    }, label = { Text(id) })
                }
            }
        }
    }
}

@Composable internal fun ProfileEditor(model: SamlDiagnosticViewModel, source: XmlProfile?,
                                      duplicate: Boolean, done: () -> Unit) {
    val old = source?.options ?: ProfileOptions()
    val input = source?.proposals?.inputs?.takeIf { it.isNotEmpty() } ?: ProposalProfile.AES256_SHA256.inputs
    val first = remember { Phase(input[0], input[1]) }
    val second = remember { Phase(input[2], input[3]) }
    var automatic by remember { mutableStateOf(source?.proposals?.ike == null && source != null) }
    var name by remember { mutableStateOf(source?.name.orEmpty() + if (duplicate) " copy" else "") }
    var description by remember { mutableStateOf(old.description) }
    var host by remember { mutableStateOf(source?.gateway?.host.orEmpty()) }
    var port by remember { mutableStateOf((source?.gateway?.samlPort ?: GatewayProfile.DEFAULT_SAML_PORT).toString()) }
    var ike by remember { mutableStateOf(old.port.toString()) }
    var local by remember { mutableStateOf(source?.localId.orEmpty()) }
    var remote by remember { mutableStateOf(source?.responder.orEmpty()) }
    var lifetime by remember { mutableStateOf(old.ikeLife.toString()) }
    var childLife by remember { mutableStateOf(old.espLife.toString()) }
    var dpd by remember { mutableStateOf(old.dpd.toString()) }
    var keep by remember { mutableStateOf(old.keepAlive.toString()) }
    var mtu by remember { mutableStateOf(old.mtu.toString()) }
    var fragment by remember { mutableStateOf(old.fragmentation) }
    var dns by remember { mutableStateOf(old.dns) }
    var route by remember { mutableStateOf(old.routing) }
    var pending by remember { mutableStateOf<XmlProfile?>(null) }
    var error by remember { mutableStateOf("") }
    var replace by remember { mutableStateOf(false) }
    val same = source?.sealedKey != null && source.gateway.host == host.trim().lowercase() &&
        source.gateway.samlPort == port.toIntOrNull() && source.options.port == ike.toIntOrNull() &&
        source.localId == local.trim() && source.responder == remote.trim()

    fun save(item: XmlProfile, key: CharArray?) {
        if (model.saveProfile(source, item, duplicate, key)) done()
        else error = "Could not save securely. Check device storage and key length."
    }
    Text(when { duplicate -> "Duplicate profile"; source != null -> "Edit profile"; else -> "New profile" },
        style = MaterialTheme.typography.headlineMedium)
    Text("IKEv2 / IPsec • Mode Config\nBrowser SAML + EAP • Gateway PSK • NAT-T")
    Field("Profile name", name) { name = it }
    Field("Description", description) { description = it }
    Field("Remote gateway", host) { host = it }
    Field("SAML HTTPS port", port, true) { port = it }
    Field("IKE UDP port", ike, true) { ike = it }
    Field("Local ID (optional)", local) { local = it }
    Field("Remote ID (blank for automatic)", remote) { remote = it }
    if (same) Text("A saved PSK is available for this gateway and identity.")
    else if (source?.sealedKey != null) Text("The original PSK will not transfer to a different endpoint or identity.")
    Toggle(if (same) "Replace PSK on save" else "Enter PSK on save", replace) { replace = it }
    if (!same && !replace) Text("You will be prompted for a PSK on first connection.")
    Toggle("Automatic proposals", automatic) { automatic = it }
    Section("Phase 1 • IKE") {
        if (!automatic) Proposals(first, false)
        Field("Key lifetime (seconds)", lifetime, true) { lifetime = it }
    }
    Section("Phase 2 • ESP") {
        if (!automatic) Proposals(second, true)
        Field("Key lifetime (seconds)", childLife, true) { childLife = it }
    }
    Section("Advanced") {
        Field("DPD interval (seconds, 0 disables)", dpd, true) { dpd = it }
        Field("NAT keepalive (seconds, 0 disables)", keep, true) { keep = it }
        Field("Tunnel MTU (1280–1500)", mtu, true) { mtu = it }
        Toggle("IKE fragmentation", fragment) { fragment = it }
        Field("VPN DNS IPv4 (blank for automatic)", dns) { dns = it }
        Text("Separate addresses with commas. DNS must be reachable over VPN routes.")
        Choose(route.label, RouteRequirement.entries.map { it.label }, fill) { label ->
            route = RouteRequirement.entries.first { it.label == label }
        }
        Text("Automatic uses gateway routes. A required mode stops setup if the server returns different routes.")
    }
    if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
    Button(onClick = {
        error = ""
        try {
            val gateway = GatewayProfile.parse(host, port)
            require(IkeRequest.validLocalId(local.trim())) { "Invalid Local ID." }
            if (remote.isNotBlank()) require(GatewayProfile.parse(remote, "500").host != "0.0.0.0") { "Invalid Remote ID." }
            val proposal = if (automatic) ProposalProfile.AUTOMATIC else {
                require(first.groups.isNotEmpty() && (!second.pfs || second.groups.isNotEmpty())) { "Select DH groups in each enabled phase." }
                require(listOf(first, second).all { it.suites.distinct().size == it.suites.size }) { "Remove duplicate proposals within each phase." }
                ProposalProfile.create(first.pairs(), first.ids(), second.pairs(), second.ids().takeIf { second.pfs })
            }
            val options = ProfileOptions(description, ike.toInt(), lifetime.toInt(), childLife.toInt(),
                dpd.toInt(), keep.toInt(), mtu.toInt(), fragment, dns.replace(" ", ""), route)
            val item = XmlProfile(name.trim().ifBlank { gateway.host }, gateway, local.trim(), proposal,
                null, remote.trim(), options = options)
            if (replace) pending = item else save(item, null)
        } catch (_: NumberFormatException) { error = "Fill all numeric fields, including lifetimes and intervals." }
          catch (e: IllegalArgumentException) { error = e.message ?: "Check the profile settings." }
    }, modifier = fill) { Text(if (duplicate) "Save copy" else "Save profile") }
    pending?.let { item ->
        val context = LocalContext.current
        val field = remember { EditText(context).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSaveEnabled = false
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            setTextColor(android.graphics.Color.WHITE)
        } }
        DisposableEffect(field) { onDispose { field.text.clear() } }
        AlertDialog(onDismissRequest = { pending = null },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("Gateway pre-shared key") },
            text = { AndroidView(factory = { field }, modifier = fill) },
            confirmButton = { TextButton(onClick = {
                val chars = CharArray(field.length())
                field.text.getChars(0, chars.size, chars, 0)
                field.text.clear()
                pending = null
                try { save(item, chars) } finally { chars.fill('\u0000') }
            }) { Text("Save encrypted") } },
            dismissButton = { TextButton(onClick = { pending = null }) { Text("Cancel") } })
    }
}

@Composable internal fun SslEditor(model: SamlDiagnosticViewModel, source: XmlProfile?,
                                   duplicate: Boolean, done: () -> Unit) {
    var name by remember { mutableStateOf(source?.name.orEmpty() + if (duplicate) " copy" else "") }
    var host by remember { mutableStateOf(source?.gateway?.host.orEmpty()) }
    var port by remember { mutableStateOf(source?.gateway?.samlPort?.toString() ?: "443") }
    var realm by remember { mutableStateOf(source?.sslRealm.orEmpty()) }
    var callback by remember { mutableStateOf(source?.options?.port?.toString() ?: "8020") }
    var error by remember { mutableStateOf(false) }
    var saml by remember(source) { mutableStateOf(source?.passwordLogin == false) }
    var rememberLogin by remember(source) { mutableStateOf(!duplicate && source?.sealedLogin != null) }
    var replaceLogin by remember(source) { mutableStateOf(false) }
    var pendingLogin by remember { mutableStateOf<XmlProfile?>(null) }
    Text("FortiGate SSL VPN", style = MaterialTheme.typography.headlineMedium)
    Field("Profile name", name) { name = it }
    Field("Gateway or host/realm", host) { host = it }
    Field("SSL VPN port", port, true) { port = it }
    Field("Realm (optional)", realm) { realm = it }
    Row(fill.toggleable(value = saml, role = Role.Checkbox, onValueChange = {
        saml = it
        if (saml) rememberLogin = false
        error = false
    }), verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = saml, onCheckedChange = null, modifier = Modifier.padding(12.dp))
        Text("Enable Single Sign-On (SAML)")
    }
    if (saml) {
        Text("Sign in through your browser.")
        Field("Local SAML callback port", callback, true) { callback = it }
        Text("The callback port must match the gateway’s external browser setting. Default 8020.")
    } else {
        Row(fill.toggleable(value = rememberLogin, role = Role.Checkbox, onValueChange = {
            rememberLogin = it
            if (!it) replaceLogin = true
        }), verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = rememberLogin, onCheckedChange = null, modifier = Modifier.padding(12.dp))
            Text("Save username and password")
        }
        if (rememberLogin) {
            Text("Encrypted on this device. MFA is still required when requested.")
            if (!duplicate && source?.sealedLogin != null && !replaceLogin) {
                TextButton(onClick = { replaceLogin = true }) { Text("Change saved login") }
            }
        } else Text("Enter your username and password when connecting.")
    }
    Text("Public FortiGate DNS outside split routes uses the direct network. Other DNS stays in the tunnel.")
    if (error) Text("Check the hostname, ports and name. Realm must match the gateway path.", color = MaterialTheme.colorScheme.error)
    Button(onClick = {
        val saved = runCatching {
            val (gateway, resolved) = sslAddress(host, port, realm)
            val label = name.trim().ifBlank { gateway.host }
            require(label.length <= 128 && label.none { it.isISOControl() })
            val local = if (saml) callback.toInt() else source?.options?.port ?: 8020
            require(local in 1024..65535)
            val item = XmlProfile(label, gateway, "", ProposalProfile.AUTOMATIC, null,
                options = ProfileOptions(port = local), sslRealm = resolved, passwordLogin = !saml)
            when {
                saml || !rememberLogin -> model.saveProfile(source, item, duplicate, null)
                !duplicate && !replaceLogin && source?.sealedLogin != null && source.sameLoginScope(item) ->
                    model.saveProfile(source, item.withLogin(source.sealedLogin), false, null)
                else -> {
                    pendingLogin = item
                    false
                }
            }
        }.getOrDefault(false)
        if (saved) done() else error = pendingLogin == null
    }, modifier = fill) { Text("Save profile") }
    pendingLogin?.let { item ->
        val prompt = remember(item) { LoginPrompt(item.gateway, false) }
        LoginDialog(prompt, dismiss = { pendingLogin = null }, save = { user, password ->
            pendingLogin = null
            if (model.saveLoginProfile(source, item, duplicate, user, password)) done() else error = true
        })
    }
}

@Composable internal fun LoginDialog(prompt: LoginPrompt, dismiss: (() -> Unit)? = null,
                                    save: ((String, CharArray) -> Unit)? = null) {
    val context = LocalContext.current
    var username by remember { mutableStateOf("") }
    val secret = remember { EditText(context).apply {
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        isSaveEnabled = false
        importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        setTextColor(android.graphics.Color.WHITE)
        setHintTextColor(android.graphics.Color.LTGRAY)
        hint = if (prompt.otp) "One-time code" else "Password"
    } }
    DisposableEffect(secret) { onDispose { secret.text.clear() } }
    fun cancel() { prompt.result.cancel(false); dismiss?.invoke() }
    AlertDialog(onDismissRequest = { cancel() },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(if (save != null) "Save encrypted login" else if (prompt.otp) "Verification code" else "SSL VPN sign-in") },
        text = { Column {
            Text("${prompt.gateway.host}:${prompt.gateway.samlPort}")
            if (!prompt.otp) Field("Username", username) { username = it }
            AndroidView(factory = { secret }, modifier = fill)
        } },
        confirmButton = { TextButton(onClick = {
            if (secret.length() > 0 && (prompt.otp || username.isNotBlank())) {
                val chars = CharArray(secret.length())
                secret.text.getChars(0, chars.size, chars, 0)
                secret.text.clear()
                if (save != null) {
                    try { save(username.trim(), chars) } finally { chars.fill('\u0000') }
                } else if (!prompt.result.complete(username.trim() to chars)) chars.fill('\u0000')
            }
        }) { Text(if (save == null) "Sign in" else "Save") } },
        dismissButton = { TextButton(onClick = { cancel() }) { Text("Cancel") } })
}
