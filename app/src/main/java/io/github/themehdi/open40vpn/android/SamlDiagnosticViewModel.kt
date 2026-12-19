// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.net.URI
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class SamlPhase {
    IDLE, BOOTSTRAPPING, READY, WAITING, CALLBACK, FAILED, CANCELLED
}

/**
 * Survives activity rotation and does not store tokens in UI state. This is
 * explicitly a pre-auth diagnostic; no VpnService or IKE engine is active.
 */
class SamlDiagnosticViewModel(application: Application) : AndroidViewModel(application) {
    internal var gateway by mutableStateOf("")
        private set
    internal var port by mutableStateOf(GatewayProfile.DEFAULT_SAML_PORT.toString())
        private set
    internal var phase by mutableStateOf(SamlPhase.IDLE)
        private set
    internal var message by mutableStateOf<String?>(null)
        private set
    internal val busy: Boolean
        get() = phase in setOf(SamlPhase.BOOTSTRAPPING, SamlPhase.READY, SamlPhase.WAITING)

    private var active: SamlSession? = null
    private var pending: SamlStart? = null
    private var job: Job? = null
    private var launchExpiry: Job? = null

    internal fun updateGateway(value: String) {
        if (busy) return
        gateway = value.take(253)
        resetFeedback()
    }

    internal fun updatePort(value: String) {
        if (busy) return
        port = value.take(5)
        resetFeedback()
    }

    private fun resetFeedback() {
        phase = SamlPhase.IDLE
        message = null
    }

    internal fun start() {
        if (busy) return
        val profile = try {
            GatewayProfile.parse(gateway, port)
        } catch (e: IllegalArgumentException) {
            phase = SamlPhase.FAILED
            message = e.message ?: "Invalid gateway profile."
            return
        }

        val session = SamlSession()
        active = session
        phase = SamlPhase.BOOTSTRAPPING
        message = "Contacting the SAML service over HTTPS…"
        job = viewModelScope.launch {
            try {
                val start = withContext(Dispatchers.IO) { session.prepare(profile, installationUid()) }
                if (active !== session) return@launch
                pending = start
                phase = SamlPhase.READY
                message = "The gateway returned a valid sign-in URL. Open your browser to continue."
                launchExpiry = viewModelScope.launch {
                    delay(60_000)
                    if (active === session && phase == SamlPhase.READY) {
                        finish(session, SamlPhase.FAILED, "The browser launch expired. Start a new test.")
                    }
                }
            } catch (e: CancellationException) {
                session.close()
                throw e
            } catch (e: Exception) {
                finish(session, SamlPhase.FAILED, safeError(e))
            }
        }
    }

    internal fun openBrowser(launch: (URI) -> Unit) {
        val session = active ?: return
        if (phase != SamlPhase.READY) return
        val start = pending ?: return
        pending = null
        launchExpiry?.cancel()
        launchExpiry = null
        phase = SamlPhase.WAITING
        message = "Complete SSO in the browser, then return here."
        try {
            launch(start.url)
        } catch (_: Exception) {
            finish(session, SamlPhase.FAILED, "No browser could open the validated sign-in URL.")
            return
        }
        job = viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    // Exercise the scoped handoff, but do not retain credentials
                    // or connect until the authenticated native engine is available.
                    session.consumeForIke { _, _, _ -> }
                }
                finish(session, SamlPhase.CALLBACK, "SAML callback received. No VPN tunnel is connected.")
            } catch (e: CancellationException) {
                session.close()
                throw e
            } catch (e: Exception) {
                finish(session, SamlPhase.FAILED, safeError(e))
            }
        }
    }

    internal fun cancel() {
        val session = active ?: return
        job?.cancel()
        finish(session, SamlPhase.CANCELLED, "SAML test cancelled.")
    }

    private fun finish(session: SamlSession, final: SamlPhase, text: String) {
        session.close()
        if (active !== session) return
        active = null
        pending = null
        job = null
        launchExpiry?.cancel()
        launchExpiry = null
        phase = final
        message = text
    }

    private fun safeError(e: Exception) = when (e) {
        is SamlFailure, is SamlProtocolException -> e.message ?: "SAML test failed."
        else -> "SAML test failed. Check connectivity and try again."
    }

    /** Stable per-installation UID; no authentication token, PSK or password is stored. */
    private fun installationUid(): String {
        synchronized(UID_LOCK) {
            val prefs = getApplication<Application>().getSharedPreferences("install_identity", 0)
            val previous = prefs.getString("uid", null)
            if (previous != null && previous.matches(Regex("[0-9a-fA-F]{32}"))) return previous
            val uid = SamlProtocol.newUid()
            if (!prefs.edit().putString("uid", uid).commit()) {
                throw SamlFailure("Could not store the installation identity.")
            }
            return uid
        }
    }

    override fun onCleared() {
        active?.close()
        active = null
        pending = null
        job?.cancel()
        launchExpiry?.cancel()
        super.onCleared()
    }

    companion object {
        private val UID_LOCK = Any()
    }
}
