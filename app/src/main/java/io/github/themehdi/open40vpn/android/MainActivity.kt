// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import androidx.lifecycle.repeatOnLifecycle
import android.os.Bundle
import android.net.VpnService
import android.widget.EditText
import android.text.InputType
import androidx.activity.result.contract.ActivityResultContracts
import android.content.Intent
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.lifecycle.ViewModelProvider

class MainActivity : ComponentActivity() {
    private var keyDialog: android.app.AlertDialog? = null

    override fun onResume() {
        super.onResume()
        val model = ViewModelProvider(this)[SamlDiagnosticViewModel::class.java]
        if (model.needsPassword && keyDialog == null) promptKey(model, true)
    }

    override fun onStop() {
        keyDialog?.dismiss()
        super.onStop()
    }

    private fun promptKey(model: SamlDiagnosticViewModel, importing: Boolean = false) {
        fun cancelPrompt() = if (importing) model.cancelImport() else model.cancel()
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSaveEnabled = false
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            filters = arrayOf(android.text.InputFilter.LengthFilter(if (importing) 1024 else 256))
        }
        val dialog = android.app.AlertDialog.Builder(this)
            .setTitle(if (importing) "XML import password" else "IPsec profile • Pre-shared key")
            .setMessage(if (importing) model.message ?: "Unlock once to save the profiles securely on this device." else "This key will be encrypted on this device for future connections.")
            .setView(input)
            .setPositiveButton(if (importing) "Import" else "Continue") { _, _ ->
                val key = CharArray(input.length())
                input.text.getChars(0, key.size, key, 0)
                try { if (importing) model.unlockImport(key) else model.start(key) } finally { key.fill('\u0000') }
            }
            .setNegativeButton("Cancel") { _, _ -> cancelPrompt() }
            .setOnCancelListener { cancelPrompt() }
            .setOnDismissListener { input.text.clear(); keyDialog = null }.create()
        dialog.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        keyDialog = dialog
        dialog.show()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val model = ViewModelProvider(this)[SamlDiagnosticViewModel::class.java]
        fun startProfile() {
            model.imported?.takeIf { it.passwordLogin }?.let {
                org.strongswan.android.logic.CharonVpnService.connect(this, SslRequest(it.gateway, charArrayOf(), it.sslRealm, it.takeIf { profile -> profile.sealedLogin != null }))
                return
            }
            if (model.protectedKey || model.imported?.sslRealm != null) model.start()
            else if (keyDialog == null) promptKey(model)
        }
        val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK && VpnService.prepare(this) == null) startProfile()
        }
        val xml = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) model.readXml(uri)
        }
        setContent {
            androidx.compose.runtime.LaunchedEffect(model.phase) {
                lifecycle.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.RESUMED) {
                    when (model.phase) {
                        SamlPhase.READY -> model.openBrowser { url ->
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url.toASCIIString()))
                                .addCategory(Intent.CATEGORY_BROWSABLE))
                        }
                        SamlPhase.CONFIRM -> model.connect()
                        else -> Unit
                    }
                }
            }
            androidx.compose.runtime.LaunchedEffect(model.phase, model.needsPassword) {
                if (model.needsPassword) {
                    if (keyDialog == null) promptKey(model, true)
                } else if (model.phase != SamlPhase.CONFIRM) keyDialog?.dismiss()
            }
            val colors = darkColorScheme(primary = Color(0xFF70E6C0), onPrimary = Color(0xFF06251F),
                surface = Color(0xFF0B1522), surfaceVariant = Color(0xFF192A3E),
                onSurface = Color(0xFFF4F8FF), onSurfaceVariant = Color(0xFFB2C5DA))
            MaterialTheme(colorScheme = colors) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    ProfileScreen(model, { xml.launch(arrayOf("*/*")) }, {
                        val intent = VpnService.prepare(this)
                        if (intent == null) startProfile() else consent.launch(intent)
                    }, exit = { finishAndRemoveTask() })
                }
            }
        }
    }
}
