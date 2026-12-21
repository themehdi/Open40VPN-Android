// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.findViewTreeLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import org.strongswan.android.logic.CharonVpnService as Vpn
import java.util.Locale

private val mint = Color(0xFF70E6C0)
private val amber = Color(0xFFFFBB70)
private val muted = Color(0xFFA6BCD3)
private val panel = Color(0xFF142437)
private val wide = Modifier.fillMaxWidth()
private enum class Page { Home, Configure, Ssl, Manual, Edit, Duplicate, Settings, About }

@Composable
internal fun ProfileScreen(model: SamlDiagnosticViewModel, importXml: () -> Unit, prepare: () -> Unit, exit: () -> Unit) {
    Vpn.prompt.value?.let { prompt -> key(prompt) { LoginDialog(prompt) } }
    var page by rememberSaveable { mutableStateOf(Page.Home) }
    var confirmExit by remember { mutableStateOf(false) }
    fun closeApp() {
        confirmExit = false
        model.cancel()
        if (model.unlocking || model.needsPassword) model.cancelImport()
        if (Vpn.busy.value) Vpn.disconnect()
        exit()
    }
    if (confirmExit) AlertDialog(onDismissRequest = { confirmExit = false },
        title = { Text("Exit Open40VPN?") },
        text = { Text(if (Vpn.busy.value) "The VPN will disconnect before closing."
            else "Your current operation will be cancelled. Saved profiles will stay on this device.") },
        confirmButton = { TextButton(onClick = { closeApp() }) { Text("Exit") } },
        dismissButton = { TextButton(onClick = { confirmExit = false }) { Text("Cancel") } })
    var menu by remember { mutableStateOf(false) }
    var chart by rememberSaveable { mutableStateOf(true) }
    val started = Vpn.started.value
    val profile = model.imported
    BackHandler(page != Page.Home) { page = Page.Home }
    Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).imePadding(),
        horizontalAlignment = Alignment.CenterHorizontally) {
        Row(Modifier.widthIn(max = 560.dp).fillMaxWidth().padding(14.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Box {
                IconButton(onClick = { menu = true }, modifier = Modifier.semantics { contentDescription = "Menu" }) {
                    Text("☰", fontSize = 24.sp)
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    for ((label, target) in listOf("Home" to Page.Home, "Configure VPN" to Page.Configure,
                        "Settings" to Page.Settings, "About" to Page.About)) {
                        DropdownMenuItem(text = { Text(label) }, enabled = !model.busy || target != Page.Configure,
                            onClick = { page = target; menu = false })
                    }
                    HorizontalDivider()
                    DropdownMenuItem(text = { Text("Exit") }, onClick = {
                        menu = false
                        if (model.busy || page in listOf(Page.Manual, Page.Ssl, Page.Edit, Page.Duplicate)) {
                            confirmExit = true
                        } else closeApp()
                    })
                }
            }
            Text("Open40VPN", fontSize = 21.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            if (page == Page.Home) Image(painterResource(R.drawable.open40_node), null, Modifier.size(46.dp))
            else TextButton(onClick = { page = Page.Home }) { Text("Home") }
        }
        key(page, started, model.busy) {
            Column(Modifier.widthIn(max = 560.dp).fillMaxWidth().weight(1f)
                .verticalScroll(rememberScrollState()).padding(horizontal = 22.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)) {
                when (page) {
                    Page.Home -> when {
                        started > 0 -> Connected(started, profile, chart)
                        Vpn.busy.value -> {
                            Heading(Vpn.status.value)
                            LinearProgressIndicator(wide)
                            OutlinedButton(onClick = Vpn::disconnect, modifier = wide) { Text("Disconnect") }
                        }
                        model.busy -> {
                            Heading(when {
                                model.reading -> "Reading profiles"
                                model.unlocking -> model.importProgress
                                model.needsPassword -> "Unlock profiles"
                                else -> "Signing in"
                            })
                            LinearProgressIndicator(wide)
                            model.message?.let { Text(it) }
                            if (!model.reading) OutlinedButton(onClick = {
                                if (model.unlocking || model.needsPassword) model.cancelImport() else model.cancel()
                            }) { Text("Cancel") }
                        }
                        else -> {
                            if (model.storageError) {
                                Heading("Profiles unavailable")
                            } else if (profile == null) {
                                Heading("Configure VPN")
                                Text("Import VPN profiles or set up a connection manually.", color = muted)
                                Button(onClick = { page = Page.Configure }, modifier = wide.height(54.dp)) {
                                    Text("Configure VPN")
                                }
                            } else {
                                var actions by remember { mutableStateOf(false) }
                                var delete by remember { mutableStateOf(false) }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(Modifier.weight(1f)) { ProfilePicker(model, profile) }
                                    Box {
                                        IconButton(onClick = { actions = true }, modifier = Modifier.semantics {
                                            contentDescription = "Manage selected profile"
                                        }) { Text("⋮", fontSize = 28.sp) }
                                        DropdownMenu(expanded = actions, onDismissRequest = { actions = false }) {
                                            DropdownMenuItem(text = { Text("Edit") }, onClick = { actions = false; page = Page.Edit })
                                            DropdownMenuItem(text = { Text("Duplicate") }, onClick = { actions = false; page = Page.Duplicate })
                                            DropdownMenuItem(text = { Text("Delete") }, onClick = { actions = false; delete = true })
                                        }
                                    }
                                }
                                if (delete) AlertDialog(onDismissRequest = { delete = false },
                                    title = { Text("Delete profile?") },
                                    text = { Text("Remove ${profile.name} and its saved key from this device?") },
                                    confirmButton = { TextButton(onClick = { delete = false; model.deleteProfile(profile) }) { Text("Delete") } },
                                    dismissButton = { TextButton(onClick = { delete = false }) { Text("Cancel") } })
                                if (profile.options.description.isNotBlank()) Text(profile.options.description)
                                Text("${profile.gateway.host}:${profile.gateway.samlPort}", color = muted)
                                Button(onClick = prepare, modifier = wide.height(54.dp)) { Text("Connect", fontSize = 18.sp) }
                            }
                            model.message?.takeIf { it.isNotBlank() }?.let { Text(it, color = amber) }
                            if (Vpn.status.value != "Not connected") Text(Vpn.status.value, color = muted)
                            if (model.skipped.isNotEmpty()) Text("Skipped XML entries  " + model.skipped.joinToString())
                        }
                    }
                    Page.Configure -> {
                        Heading("Configure VPN")
                        Text("VPN type", color = muted)
                        var selected by rememberSaveable { mutableStateOf(false) }
                        OutlinedButton(onClick = { selected = !selected }, modifier = wide) {
                            Text("FortiGate IKEv2 / IPsec • SAML  " + if (selected) "−" else "+")
                        }
                        OutlinedButton(onClick = { page = Page.Ssl }, modifier = wide) {
                            Text("FortiGate SSL VPN")
                        }
                        if (selected) {
                            Button(onClick = { page = Page.Home; importXml() }, modifier = wide) { Text("Import XML") }
                            OutlinedButton(onClick = { page = Page.Manual }, modifier = wide) { Text("Manual entry") }
                            Text("Verify the source before import. Profiles and keys are encrypted on this device. Import replaces previous XML profiles and keeps manual ones.", color = muted)
                        }
                    }
                    Page.Ssl -> SslEditor(model, null, false) { page = Page.Home }
                    Page.Manual -> ProfileEditor(model, null, false) { page = Page.Home }
                    Page.Edit, Page.Duplicate -> if (profile != null && !model.busy) {
                        if (profile.sslRealm != null) SslEditor(model, profile, page == Page.Duplicate) { page = Page.Home }
                        else ProfileEditor(model, profile, page == Page.Duplicate) { page = Page.Home }
                    }
                    Page.Settings -> {
                        Heading("Settings")
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Show live traffic graph", Modifier.weight(1f))
                            Switch(chart, onCheckedChange = { chart = it })
                        }
                        OutlinedButton(onClick = { page = Page.Configure }, enabled = !model.busy) { Text("Configure VPN") }
                        var clear by remember { mutableStateOf(false) }
                        if (model.protectedKey) OutlinedButton(onClick = model::forgetKey, enabled = !model.busy) {
                            Text("Forget selected profile key")
                        }
                        OutlinedButton(onClick = { clear = true },
                            enabled = !model.busy && (profile != null || model.storageError)) { Text("Clear saved profiles") }
                        if (clear) AlertDialog(onDismissRequest = { clear = false },
                            title = { Text("Remove all profiles and saved keys?") },
                            confirmButton = { TextButton(onClick = { model.selectXml(null); page = Page.Home }) { Text("Remove all") } },
                            dismissButton = { TextButton(onClick = { clear = false }) { Text("Cancel") } })
                    }
                    Page.About -> AboutPage()
                }
                Spacer(Modifier.height(12.dp))
            }
        }
    }
}

@Composable private fun ProtocolBadge(profile: XmlProfile) {
    val ssl = profile.sslRealm != null
    val tint = if (ssl) Color(0xFF8DCBFF) else mint
    Surface(color = tint.copy(alpha = 0.13f), shape = RoundedCornerShape(6.dp)) {
        Text(if (profile.passwordLogin) "SSL • Password" else if (ssl) "SSL • SAML" else "IPsec", color = tint, fontWeight = FontWeight.Bold,
            fontSize = 12.sp, lineHeight = 16.sp, modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp))
    }
}

@Composable private fun ProfilePicker(model: SamlDiagnosticViewModel, selected: XmlProfile) {
    var open by remember { mutableStateOf(false) }
    Surface(onClick = { open = true }, modifier = wide, color = panel, shape = RoundedCornerShape(16.dp)) {
        Row(Modifier.padding(18.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(selected.name, modifier = Modifier.weight(1f), fontSize = 18.sp, maxLines = 1,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.width(6.dp))
            ProtocolBadge(selected)
            Text("  ▾", color = mint, fontSize = 22.sp)
        }
    }
    if (!open) return
    val choices = model.choices
    var refresh by remember { mutableIntStateOf(0) }
    var values by remember(choices) { mutableStateOf<Map<Endpoint, Latency?>>(emptyMap()) }
    var checking by remember(choices, refresh) { mutableStateOf(true) }
    val view = androidx.compose.ui.platform.LocalView.current
    LaunchedEffect(choices, refresh, view) {
        val lifecycle = view.findViewTreeLifecycleOwner()?.lifecycle ?: return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            checking = true
            values = checkGateways(choices.map { it.gateway.endpoint() })
            checking = false
        }
    }
    val lowest = values.lowestMillis()
    val best = if (lowest == null) null else choices.firstOrNull { values[it.gateway.endpoint()]?.ms == lowest }
    AlertDialog(onDismissRequest = { open = false },
        title = {
            Column {
                Text("Profiles (${choices.size})")
                Text("Lower latency is better", style = MaterialTheme.typography.bodySmall, color = muted)
                Text(when {
                    checking -> "Checking gateways…"
                    best == null -> "No replies · You can still connect"
                    else -> "Lowest: $lowest ms · ${best.name}"
                }, style = MaterialTheme.typography.bodyMedium, color = mint, maxLines = 1,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
            }
        },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                choices.forEach { item ->
                    key(item) {
                        val latency = values[item.gateway.endpoint()]
                        Row(wide.clickable { model.selectXml(item); open = false }.padding(vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(item.name, color = if (item === selected) mint else Color.White)
                                Text(item.gateway.host, color = muted, fontSize = 12.sp)
                                Spacer(Modifier.height(4.dp))
                                ProtocolBadge(item)
                            }
                            Column(horizontalAlignment = Alignment.End, modifier = Modifier.width(92.dp).padding(end = 6.dp)) {
                                if (checking || latency == null) {
                                    Text(if (checking) "…" else "No reply", color = muted, fontSize = 13.sp)
                                    Text(" ", fontSize = 12.sp)
                                } else {
                                    val tint = when (latency.band) {
                                        0 -> mint
                                        1 -> Color(0xFFFFE082)
                                        2 -> amber
                                        else -> Color(0xFFFF9292)
                                    }
                                    Text("${latency.ms} ms", color = tint, fontWeight = FontWeight.Bold)
                                    val winner = latency.ms == lowest
                                    Text(if (winner) "Lowest · ${latency.method}" else latency.method,
                                        color = if (winner) mint else muted, fontSize = 12.sp)
                                }
                            }
                            RadioButton(selected = item === selected, onClick = null)
                        }
                    }
                }
            }
        },
        dismissButton = { TextButton(onClick = { refresh++ }, enabled = !checking) { Text("Refresh") } },
        confirmButton = { TextButton(onClick = { open = false }) { Text("Cancel") } })
}

@Composable private fun Heading(value: String) {
    Text(value, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
}

private fun volume(bytes: Long): String {
    val unit = when {
        bytes >= 1_000_000_000 -> 3
        bytes >= 1_000_000 -> 2
        bytes >= 1_000 -> 1
        else -> 0
    }
    return String.format(Locale.US, "%.1f %s", bytes / Math.pow(1000.0, unit.toDouble()),
        listOf("B", "KB", "MB", "GB")[unit])
}

@Composable private fun Connected(started: Long, profile: XmlProfile?, chart: Boolean) {
    var total by remember { mutableStateOf(0L to 0L) }
    var seconds by remember { mutableLongStateOf(0) }
    val history = remember { mutableStateListOf<Pair<Long, Long>>() }
    var details by remember { mutableStateOf(false) }
    val owner = androidx.compose.ui.platform.LocalView.current
    LaunchedEffect(started) {
        val lifecycle = owner.findViewTreeLifecycleOwner()?.lifecycle ?: return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            var previous = SystemClock.elapsedRealtime()
            total = Vpn.counters() ?: return@repeatOnLifecycle
            history.clear()
            while (true) {
                seconds = (previous - started).coerceAtLeast(0) / 1000
                delay(1000)
                val now = SystemClock.elapsedRealtime()
                val next = Vpn.counters() ?: break
                history += trafficRate(total, next, now - previous)
                if (history.size > 60) history.removeAt(0)
                total = next
                previous = now
            }
        }
    }
    Row(wide, horizontalArrangement = Arrangement.SpaceBetween) {
        Text("●  Tunnel active", color = mint, fontWeight = FontWeight.Bold)
        Text(String.format(Locale.US, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60))
    }
    Surface(color = panel, shape = RoundedCornerShape(26.dp), modifier = wide) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            profile?.let { ProtocolBadge(it) }
            Heading(profile?.name ?: "Open40VPN")
            Text(profile?.gateway?.host.orEmpty(), color = muted)
            Text(Vpn.status.value.substringAfterLast('\n'), color = mint)
            OutlinedButton(onClick = Vpn::disconnect, modifier = wide.height(50.dp)) { Text("Disconnect") }
        }
    }
    val last = history.lastOrNull()
    Row(wide, horizontalArrangement = Arrangement.SpaceBetween) {
        for (down in listOf(true, false)) {
            Column {
                Text(if (down) "↓  Download" else "↑  Upload", color = if (down) mint else amber)
                val rate = if (down) last?.first else last?.second
                Text(rate?.let { volume(it) + "/s" } ?: "—", fontSize = 21.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
    if (chart) {
        Canvas(wide.height(120.dp).background(panel, RoundedCornerShape(16.dp)).padding(12.dp)) {
            val peak = (history.maxOfOrNull { maxOf(it.first, it.second) } ?: 0).coerceAtLeast(1)
            for (i in 0..4) {
                val y = size.height * i / 4
                drawLine(muted.copy(alpha = 0.2f), Offset(0f,y), Offset(size.width,y))
            }
            for (down in listOf(true, false)) {
                var previous: Offset? = null
                history.forEachIndexed { index, rates ->
                    val rate = if (down) rates.first else rates.second
                    val point = Offset(size.width * (60 - history.size + index) / 59f,
                        size.height * (1f - rate.toFloat() / peak))
                    previous?.let { drawLine(if (down) mint else amber, it, point, 2.dp.toPx()) }
                    previous = point
                }
            }
        }
        Text("Live tunnel traffic  •  Last 60 seconds", color = muted, fontSize = 13.sp)
    }
    OutlinedButton(onClick = { details = true }, modifier = wide) { Text("More Details") }
    if (details) AlertDialog(onDismissRequest = { details = false },
        title = { Text("Connection details") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(profile?.name.orEmpty(), fontWeight = FontWeight.Bold)
                Text(if (profile?.sslRealm != null) if (profile.passwordLogin) "SSL VPN • Password • PPP over TLS" else "SSL VPN • SAML • PPP over TLS" else "IKEv2 / IPsec • SAML • EAP-MSCHAPv2")
                Text("Gateway   ${profile?.gateway?.host}\nPort   ${profile?.gateway?.samlPort}")
                Text(Vpn.status.value)
                Text("Received   ${volume(total.first)}\nSent   ${volume(total.second)}")
                Text(Vpn.details())
                if (profile?.sslRealm == null) Text("Configured proposals\n${profile?.proposals?.description.orEmpty()}", color = muted)
            }
        }, confirmButton = { TextButton(onClick = { details = false }) { Text("Close") } })
}

internal fun trafficRate(before: Pair<Long, Long>, after: Pair<Long, Long>, millis: Long): Pair<Long, Long> {
    fun perSecond(delta: Long) = (delta.coerceAtLeast(0) * 1000.0 / millis.coerceAtLeast(1)).toLong()
    return perSecond(after.first - before.first) to perSecond(after.second - before.second)
}

@Composable
private fun AboutPage() {
    val handler = androidx.compose.ui.platform.LocalUriHandler.current
    var unavailable by remember { mutableStateOf<String?>(null) }
    fun open(url: String) {
        unavailable = null
        try {
            handler.openUri(url)
        } catch (_: IllegalArgumentException) {
            unavailable = url
        } catch (_: SecurityException) {
            unavailable = url
        }
    }

    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Image(painterResource(R.drawable.open40_node), null, Modifier.size(64.dp))
        Column {
            Heading("Open40VPN")
            Text("Application: ${BuildConfig.VERSION_NAME} • Android", color = muted)
        }
    }
    Text("An Android client for IKEv2/IPsec and SSL VPN gateways with browser SAML or direct SSL VPN sign-in.")
    HorizontalDivider()
    Text("Maintainer: Mehdi", fontWeight = FontWeight.SemiBold)
    OutlinedButton(onClick = { open("https://github.com/themehdi") }) {
        Text("GitHub: @themehdi", color = mint)
    }
    val project = "https://github.com/themehdi/Open40VPN-Android"
    Text(project, color = mint, modifier = Modifier.clickable(onClickLabel = "Open Android project") {
        open(project)
    }.padding(vertical = 12.dp))
    unavailable?.let { url ->
        androidx.compose.foundation.text.selection.SelectionContainer {
            Text("Unable to open link. Copy this address into your browser:\n$url", color = amber)
        }
    }
    HorizontalDivider()
    Text("License: GNU General Public License v3.0 or later (GPL-3.0-or-later)", color = muted)
}
