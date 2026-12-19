// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import android.os.Bundle
import android.content.Intent
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModelProvider
import java.net.URI

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val model = ViewModelProvider(this)[SamlDiagnosticViewModel::class.java]
        setContent {
            val colors = if (isSystemInDarkTheme()) {
                darkColorScheme(primary = Color(0xFF84D5C7), surface = Color(0xFF111B23))
            } else {
                lightColorScheme(primary = Color(0xFF006B60), surface = Color(0xFFF7FAFA))
            }
            MaterialTheme(colorScheme = colors) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    ProfileScreen(model) { url ->
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url.toASCIIString()))
                            .addCategory(Intent.CATEGORY_BROWSABLE))
                    }
                }
            }
        }
    }
}

@Composable
private fun ProfileScreen(model: SamlDiagnosticViewModel, launchBrowser: (URI) -> Unit) {
    val phase = model.phase
    Column(
        modifier = Modifier.fillMaxSize()
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier.widthIn(max = 560.dp).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Open40VPN", style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.SemiBold)
                Text("Android 0.1.0-alpha02", style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Card(colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant
            )) {
                Column(Modifier.fillMaxWidth().padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Not connected", style = MaterialTheme.typography.titleLarge)
                    Text("Development preview. SAML sign-in test only; no traffic is protected.",
                        style = MaterialTheme.typography.bodyMedium)
                }
            }
            Text("IPsec profile", style = MaterialTheme.typography.titleLarge)
            Text("IKEv2 / SAML (SSO)", style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedTextField(
                value = model.gateway,
                onValueChange = model::updateGateway,
                enabled = !model.busy,
                label = { Text("Gateway") },
                placeholder = { Text("vpn.example.com") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = model.port,
                onValueChange = model::updatePort,
                enabled = !model.busy,
                label = { Text("SAML port") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth()
            )
            when (phase) {
                SamlPhase.BOOTSTRAPPING, SamlPhase.WAITING -> Unit
                SamlPhase.READY -> {
                    Button(
                        onClick = { model.openBrowser(launchBrowser) },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Open sign-in browser") }
                }
                else -> {
                    Button(
                        onClick = model::start,
                        enabled = model.gateway.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Test SAML sign-in") }
                }
            }
            if (model.busy) {
                OutlinedButton(
                    onClick = model::cancel,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Cancel") }
            }
            model.message?.let {
                Text(it,
                    color = if (phase == SamlPhase.FAILED) MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium)
            }
            Spacer(Modifier.height(4.dp))
            Text("FortiGate SSL VPN with SAML and standard IKEv2 are planned.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
