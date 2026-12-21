// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mehdi and Open40VPN contributors
package io.github.themehdi.open40vpn.android

/** Owns a single listener from before the HTTPS POST through callback receipt. */
internal class SamlSession(
    private val transport: SamlBootstrapTransport = Http11SamlBootstrapTransport(),
    private val listenerFactory: () -> LoopbackCallback = { LoopbackCallback() }
) : AutoCloseable {
    fun bootstrapPath() = transport.bootstrapPath()
    fun directIpv4() = transport.directIpv4()

    private val lock = Any()
    @Volatile private var closed = false
    private var callback: LoopbackCallback? = null
    private var ready = false
    private var started = false
    private var ikeIdentity: Pair<GatewayProfile, String>? = null

    fun prepareSsl(profile: XmlProfile): SamlStart = synchronized(lock) {
        check(!started && !closed)
        started = true
        val start = SslLogin.start(profile)
        callback = LoopbackCallback(sslPort = profile.options.port)
        ready = true
        start
    }

    fun prepare(profile: GatewayProfile, uid: String): SamlStart {
        val listener = synchronized(lock) {
            if (closed || started) throw SamlFailure("SAML session is not available.")
            started = true
            listenerFactory().also { callback = it }
        }
        try {
            val request = SamlProtocol.bootstrapRequest(profile, uid, listener.port)
            val html = transport.fetch(request) { closed }
            val start = SamlProtocol.parseStartUrl(html, profile)
            synchronized(lock) {
                if (closed) throw SamlFailure("SAML sign-in was cancelled.")
                ikeIdentity = profile to uid
                ready = true
            }
            return start
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    fun receive(): SamlCredentials {
        val listener = synchronized(lock) {
            if (closed || !ready) throw SamlFailure("SAML session is not ready.")
            ready = false
            callback ?: throw SamlFailure("SAML callback is not available.")
        }
        try {
            val result = listener.receive()
            synchronized(lock) {
                if (closed) {
                    result.close()
                    throw SamlFailure("SAML sign-in was cancelled.")
                }
            }
            return result
        } finally {
            close()
        }
    }

    /**
     * Scoped handoff for the future IKE engine. The UID used in the bootstrap
     * is the EAP identity; the callback username is not the EAP identity.
     * The callback itself does not authenticate the gateway or the VPN.
     * The consumer must copy the password into its own scoped credential store
     * synchronously and must not log it or persist it.
     */
    fun consumeForIke(consumer: (GatewayProfile, String, CharArray) -> Unit) {
        val (profile, uid) = synchronized(lock) {
            if (closed || !ready) throw SamlFailure("SAML session is not ready.")
            ikeIdentity ?: throw SamlFailure("SAML identity is not available.")
        }
        receive().use { credentials ->
            val password = credentials.token.toCharArray()
            try {
                consumer(profile, uid, password)
            } finally {
                password.fill('\u0000')
            }
        }
    }

    override fun close() {
        synchronized(lock) {
            closed = true
            ready = false
            callback?.close()
            callback = null
            ikeIdentity = null
        }
    }
}
