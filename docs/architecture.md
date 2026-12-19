# Architecture and roadmap

## First target: FortiGate IKEv2/IPsec with SAML

The Linux implementation provides a protocol reference, not an Android
backend. Android needs a userspace engine using VpnService and a TUN file
descriptor. We plan to evaluate strongSwan's Android frontend and native
libipsec as the foundation for this engine.

| Part | Selected direction | Status |
| --- | --- | --- |
| Android UI | Kotlin, Jetpack Compose, Material 3 | Profile prototype |
| FortiGate SAML pre-auth | Platform TLS, external browser, loopback callback | Protocol helpers only |
| IKEv2/IPsec | strongSwan Android/JNI + libipsec | Not integrated |
| FortiGate SSL VPN | libopenconnect + Android TUN bridge | Research |
| Ordinary IKEv2 | strongSwan | Planned |

The IPsec pre-auth request is based on the Linux implementation: HTTPS POST
to /saml_login? with UID and REDIRECT_PORT, then validate the gateway's
/saml start URL and receive tokenid via an ephemeral loopback HTTP callback.
The 32-hex UID is the intended EAP identity and the token is the ephemeral
EAP password. The sample code does not transmit either yet. Gateway URL
validation rejects a different host/port, non-HTTPS or unexpected path/query.
Only ASCII DNS names and IPv4 are accepted in this first profile model.

## Integration milestones

1. Android UI, protocol parsing/validation, build and unit tests (this branch).
2. Implement cancellable bootstrap over platform TLS with no automatic
   redirects; bind a single-use listener to 127.0.0.1 on a random port before
   POST. Open the trusted start URL in the external browser. Bound request
   sizes/timeouts and shut the listener down on cancellation or completion.
   No browser passwords in the app. Validate on a test FortiGate with Entra ID.
   The known callback format has no nonce; loopback is not proof of identity.
   Treat credentials as untrusted until peer verification and investigate
   session binding/replay with the test gateway.
3. Pin and review strongSwan sources. Adapt the Android JNI service, including
   FortiGate compatibility and PSK + EAP where required (stock Android
   strongSwan client does not offer PSK authentication). Verify authenticated
   gateway identity; never bypass IKE or TLS authentication. Use VpnService
   consent, protect transport sockets, foreground notification and proper
   teardown, with cancellation and safe network transitions.
4. Test against FortiGate IKEv2 + SAML first. Cover failed TLS, wrong PSK,
   invalid token, MFA, routing/DNS, split/full tunnel, IPv6 leak behavior,
   Wi-Fi/mobile transition, duplicate sessions, disconnect, sleep and reboot.
   Require real device testing and security review before a release.
5. Evaluate libopenconnect Fortinet SSL/SAML support and Android integration
   (including DTLS/TLS, external-browser callback and tunnel handling). The
   exact upstream revision and SAML compatibility need verification.
6. Add standard IKEv2, secure profile storage and optional profile migration.

Upstream references:
- https://github.com/strongswan/strongswan/tree/master/src/frontends/android
- https://gitlab.com/openconnect/openconnect
- https://developer.android.com/reference/android/net/VpnService

No root or proprietary FortiClient code is planned. No release is marked
stable until the first protocol has passed device and gateway tests.
