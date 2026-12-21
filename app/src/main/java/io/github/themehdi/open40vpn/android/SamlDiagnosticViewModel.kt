// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import org.strongswan.android.logic.CharonVpnService
import java.net.URI
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class SamlPhase {
    IDLE, BOOTSTRAPPING, READY, WAITING, CONFIRM, CALLBACK, FAILED, CANCELLED
}

/** Credentials are never stored in Compose or saved instance state. */
class SamlDiagnosticViewModel(application: Application) : AndroidViewModel(application) {
    internal var gateway by mutableStateOf("")
        private set
    internal var port by mutableStateOf(GatewayProfile.DEFAULT_SAML_PORT.toString())
        private set
    internal var proposals by mutableStateOf(ProposalProfile.AES256_SHA256)
        private set

    internal var choices by mutableStateOf<List<XmlProfile>>(emptyList())
        private set
    internal var imported by mutableStateOf<XmlProfile?>(null)
        private set
    internal var reading by mutableStateOf(false)
        private set
    internal var unlocking by mutableStateOf(false)
        private set
    internal val protectedKey get() = imported?.sealedKey != null

    private val store = ProfileStore(application)
    private var xmlCount = 0
    internal var storageError by mutableStateOf(false)
        private set
    private var pendingBatch by mutableStateOf<XmlBatch?>(null)
    private var importJob: Job? = null
    internal val needsPassword get() = pendingBatch != null && !unlocking
    internal var importProgress by mutableStateOf("")
        private set
    internal var skipped by mutableStateOf<List<Int>>(emptyList())
        private set

    internal fun readXml(uri: android.net.Uri) {
        if (busy || uri.scheme != "content") return
        reading = true
        resetFeedback()
        viewModelScope.launch {
            try {
                val batch = withContext(Dispatchers.IO) {
                    val resolver = getApplication<Application>().contentResolver
                    checkNotNull(resolver.openInputStream(uri)).use(VpnXml::readBatch)
                }
                if (batch.profiles.any { it.encryptedKey != null }) {
                    pendingBatch = batch
                } else {
                    ImportedProfiles.open(batch, charArrayOf()).use { acceptImport(it) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                phase = SamlPhase.FAILED
                message = "No readable supported IKEv2 SAML profiles. Check XML format and proposal settings."
            } finally {
                reading = false
            }
        }
    }

    internal fun cancelImport() {
        pendingBatch = null
        importJob?.cancel()
        message = "Import cancelled."
    }

    internal fun unlockImport(input: CharArray) {
        val batch = pendingBatch ?: return
        if (unlocking) return
        unlocking = true
        importProgress = "Checking XML password…"
        importJob = viewModelScope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            val password = input.copyOf()
            var candidate: ImportedProfiles? = null
            try {
                withContext(Dispatchers.Default) {
                    candidate = ImportedProfiles.open(batch, password) { index ->
                        ensureActive()
                        viewModelScope.launch {
                            if (pendingBatch === batch) importProgress = "Unlocking profile $index of ${batch.profiles.size}…"
                        }
                    }
                }
                if (pendingBatch === batch) {
                    acceptImport(checkNotNull(candidate))
                    pendingBatch = null
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                message = "Incorrect password or damaged protected key. Import unchanged."
            } finally {
                candidate?.close()
                password.fill('\u0000')
                unlocking = false
                importProgress = ""
            }
        }
    }

    private suspend fun acceptImport(result: ImportedProfiles) {
        val batch = result.batch
        try {
            val items = withContext(Dispatchers.IO) {
                val catalog = store.catalog
                batch.profiles.map { item ->
                    ensureActive()
                    if (item.encryptedKey == null) item else {
                        var saved: XmlProfile? = null
                        result.useKey(item) { saved = catalog.protect(item, it) }
                        checkNotNull(saved)
                    }
                }
            }
            if (save(items + choices.drop(xmlCount), items.size)) {
                skipped = batch.skipped
                applyProfile(items.first())
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            message = "Device key unavailable. Import unchanged."
        }
    }

    private fun save(items: List<XmlProfile>, count: Int): Boolean {
        try {
            store.save(items, count)
        } catch (_: Exception) {
            message = "Could not save profiles securely. Previous list unchanged."
            return false
        }
        choices = items
        xmlCount = count
        storageError = false
        return true
    }

    internal fun forgetKey() {
        val item = imported ?: return
        if (busy || !protectedKey) return
        val replacement = item.withKey(null)
        if (save(choices.map { if (it === item) replacement else it }, xmlCount)) applyProfile(replacement)
    }

    internal fun saveLoginProfile(original: XmlProfile?, item: XmlProfile, duplicate: Boolean,
                                  username: String, password: CharArray): Boolean {
        val secured = try { store.catalog.protectLogin(item, username, password) }
            catch (_: Exception) { return false }
        return saveProfile(original, secured, duplicate, null)
    }

    internal fun saveProfile(original: XmlProfile?, item: XmlProfile, duplicate: Boolean, key: CharArray?): Boolean {
        if (busy || storageError || (original != null && original !in choices)) return false
        val saved = try {
            when {
                key != null -> store.catalog.protect(item, key)
                original != null && original.sameKeyScope(item) -> item.withKey(original.sealedKey?.copyOf())
                else -> item.withKey(null)
            }
        } catch (_: Exception) { return false }
        val next = if (original == null || duplicate) choices + saved
            else choices.map { if (it === original) saved else it }
        if (!save(next, xmlCount)) return false
        applyProfile(saved)
        return true
    }

    internal fun deleteProfile(item: XmlProfile) {
        if (busy || item !== imported) return
        if (choices.size == 1) return selectXml(null)
        val index = choices.indexOf(item)
        if (index < 0) return
        val next = choices.filterNot { it === item }
        if (save(next, if (index < xmlCount) xmlCount - 1 else xmlCount)) {
            applyProfile(next[index.coerceAtMost(next.lastIndex)])
        }
    }

    internal fun selectXml(profile: XmlProfile?) {
        if (busy) return
        if (profile == null) {
            try { store.clear() } catch (_: Exception) {
                message = "Could not clear device profiles."
                return
            }
            choices = emptyList()
            xmlCount = 0
            storageError = false
            skipped = emptyList()
        } else if (profile !in choices) return
        applyProfile(profile)
    }

    private fun applyProfile(profile: XmlProfile?) {
        if (!CharonVpnService.busy.value) CharonVpnService.status.value = "Not connected"
        if (profile != null) store.selected = choices.indexOf(profile)
        imported = profile
        gateway = profile?.gateway?.host.orEmpty()
        port = profile?.gateway?.samlPort?.toString() ?: GatewayProfile.DEFAULT_SAML_PORT.toString()
        localId = profile?.localId.orEmpty()
        peerId = profile?.responder.orEmpty()
        proposals = profile?.proposals ?: ProposalProfile.AES256_SHA256
        resetFeedback()
    }

    internal var localId by mutableStateOf("")
        private set
    internal var peerId by mutableStateOf("")
        private set
    internal var phase by mutableStateOf(SamlPhase.IDLE)
        private set
    internal var message by mutableStateOf<String?>(null)
        private set
    internal val busy: Boolean
        get() = pendingBatch != null || reading || unlocking || phase in setOf(SamlPhase.BOOTSTRAPPING, SamlPhase.READY, SamlPhase.WAITING, SamlPhase.CONFIRM) || CharonVpnService.busy.value

    private var active: SamlSession? = null
    private var pending: SamlStart? = null
    private var job: Job? = null
    private var launchExpiry: Job? = null

    init {
        reading = true
        viewModelScope.launch {
            try {
                val saved = withContext(Dispatchers.IO) { store.load() }
                if (saved != null) {
                    choices = saved.first
                    xmlCount = saved.second
                    applyProfile(choices.getOrNull(store.selected) ?: choices.first())
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                storageError = true
                message = "Saved profiles unavailable. Retry after unlocking your device or clear them in Settings."
            } finally { reading = false }
        }
    }

    private fun resetFeedback() {
        phase = SamlPhase.IDLE
        message = null
    }

    private var expectedPeer = ""
    private var sslRequest: SslRequest? = null
    private var request: IkeRequest? = null
    private var expiresAt = 0L

    internal fun start(key: CharArray? = null) {
        if (busy) return
        CharonVpnService.status.value = "Not connected"
        val ssl = imported?.takeIf { it.sslRealm != null }
        if (ssl == null && !protectedKey && (key == null || key.isEmpty())) {
            phase = SamlPhase.FAILED
            message = "A profile key is required."
            return
        }
        val profile = try {
            GatewayProfile.parse(gateway, port)
        } catch (e: IllegalArgumentException) {
            phase = SamlPhase.FAILED
            message = e.message ?: "Invalid gateway profile."
            return
        }

        run {
            if (!IkeRequest.validLocalId(localId)) {
                phase = SamlPhase.FAILED
                message = "Use a Local ID of up to 253 letters, digits, dots, underscores or hyphens."
                return
            }
            try {
                expectedPeer = GatewayProfile.parse(peerId.ifBlank { profile.host }, "500").host
                require(expectedPeer != "0.0.0.0")
            } catch (_: IllegalArgumentException) {
                phase = SamlPhase.FAILED
                message = "Enter the expected IKE gateway hostname or IPv4 address."
                return
            }
        }
        if (!protectedKey && key != null) {
            val current = imported ?: return
            val replacement = try { store.catalog.protect(current, key) } catch (_: Exception) {
                message = "Could not protect this key on the device."
                return
            }
            if (!save(choices.map { if (it === current) replacement else it }, xmlCount)) return
            imported = replacement
        }
        val mobile = if (peerId.isBlank()) MobileGateway.current(getApplication()) else null
        val session = SamlSession(Http11SamlBootstrapTransport(mobile = mobile))
        active = session
        phase = SamlPhase.BOOTSTRAPPING
        message = "Contacting the SAML service over HTTPS…"
        job = viewModelScope.launch {
            try {
                val start = withContext(Dispatchers.IO) {
                    if (ssl != null) session.prepareSsl(ssl) else session.prepare(profile, installationUid())
                }
                if (active !== session) return@launch
                if (peerId.isBlank()) {
                    expectedPeer = automaticPeer(profile.host, session.directIpv4())
                }
                pending = start
                phase = SamlPhase.READY
                message = "Opening sign-in browser…"
                launchExpiry = viewModelScope.launch {
                    delay(60_000)
                    if (active === session && phase == SamlPhase.READY) {
                        finish(session, SamlPhase.FAILED, "The browser launch expired. Tap Connect again.")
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
        message = "Complete SSO in the browser, then return here." +
            (session.bootstrapPath()?.let { "\nInitial HTTPS connection: $it" } ?: "")
        try {
            launch(start.url)
        } catch (_: Exception) {
            finish(session, SamlPhase.FAILED, "No browser could open the validated sign-in URL.")
            return
        }
        val peer = expectedPeer
        val pinAddress = peerId.isBlank()
        val clientId = localId
        val selected = proposals
        val settings = imported?.options ?: ProfileOptions()
        job = viewModelScope.launch {
            var ssl: SslRequest? = null
            var received: IkeRequest? = null
            try {
                withContext(Dispatchers.IO) {
                    val current = imported
                    if (current?.sslRealm != null) {
                        session.receive().use { ssl = SslRequest(current.gateway, it.token.toCharArray()) }
                    } else session.consumeForIke { profile, uid, token ->
                        received = IkeRequest(if (pinAddress) peer else profile.host, uid, token, peer, clientId, selected, settings)
                    }
                }
                if (active !== session) return@launch
                request = received
                received = null
                sslRequest = ssl
                ssl = null
                check(request != null || sslRequest != null)
                expiresAt = android.os.SystemClock.elapsedRealtime() + 60_000
                phase = SamlPhase.CONFIRM
                message = "Callback received. Return to the app within 60 seconds to continue."
                delay(60_000)
                finish(session, SamlPhase.FAILED, "Sign-in expired. Please start again.")
            } catch (e: CancellationException) {
                session.close()
                throw e
            } catch (e: Exception) {
                finish(session, SamlPhase.FAILED, safeError(e))
            } finally {
                received?.close()
                ssl?.close()
            }
        }
    }

    internal fun connect() {
        if (phase != SamlPhase.CONFIRM) return
        sslRequest?.let { handoff ->
            val session = active ?: return
            if (android.os.SystemClock.elapsedRealtime() >= expiresAt) {
                finish(session, SamlPhase.FAILED, "Sign-in expired. Please start again.")
                return
            }
            sslRequest = null
            job?.cancel()
            finish(session, SamlPhase.IDLE, "")
            CharonVpnService.connect(getApplication(), handoff)
            return
        }
        try {
            store.catalog.useKey(checkNotNull(imported), ::submitKey)
        } catch (_: Exception) {
            active?.let { finish(it, SamlPhase.FAILED, "Key unavailable. Import the profile again.") }
        }
    }

    private fun submitKey(psk: CharArray) {
        val session = active ?: return
        val handoff = request ?: return
        if (android.os.SystemClock.elapsedRealtime() >= expiresAt) {
            finish(session, SamlPhase.FAILED, "Sign-in expired. Please start again.")
            return
        }
        try {
            handoff.configure(psk)
        } catch (_: Exception) {
            finish(session, SamlPhase.FAILED, "Invalid gateway key.")
            return
        }
        request = null
        job?.cancel()
        finish(session, SamlPhase.IDLE, "")
        CharonVpnService.connect(getApplication(), handoff)
    }

    internal fun cancel() {
        val session = active ?: return
        job?.cancel()
        finish(session, SamlPhase.CANCELLED, "Connection cancelled.")
    }

    private fun finish(session: SamlSession, final: SamlPhase, text: String) {
        session.close()
        if (active !== session) return
        sslRequest?.close()
        sslRequest = null
        request?.close()
        request = null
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
        importJob?.cancel()
        pendingBatch = null
        active?.close()
        sslRequest?.close()
        sslRequest = null
        request?.close()
        request = null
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
