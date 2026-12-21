# Architecture and roadmap

## SSL VPN

The [SSL VPN transport](ssl-vpn.md) shares Android VPN consent, profile selection and foreground service lifecycle with IKEv2. Its Kotlin TLS and PPP implementation handles authentication, routing and traffic independently of the native IPsec engine.

## FortiGate IKEv2/IPsec with SAML

Alpha14 integrates the pinned Android charon bridge and userspace libipsec. Android VpnService owns consent and creates the TUN interface. The Linux implementation remains a separate protocol reference.

### Authentication and lifetime

1. Android requests VPN consent for the tunnel path. HTTPS bootstrap, the validated browser launch and loopback callback use the existing SAML code. The browser never receives a PSK. A local callback cannot prove peer identity.
2. The tunnel path transfers a private copy of the token to a one-use request bound to the original gateway and bootstrap UID. The user has 60 seconds to return after the callback. Manual and missing keys are collected in a protected dialog before bootstrap and sealed with Android Keystore. Temporary plaintext buffers are cleared after handoff or failure. The optional Local ID is sent as the IKE initiator identity (IDi). EAP always uses the bootstrap UID. The verified direct SAML IPv4 address supplies both destination and expected responder ID when available. Otherwise Android uses the original host. Manual profiles may override the expected ID explicitly.
3. A process-local handoff starts a foreground service. Intents, saved state and notifications contain no credentials. A serialized worker gives JNI byte arrays to the patched Android credential provider. It registers SHARED_EAP for the UID and SHARED_IKE for the exact peer. These values never enter the settings parser. The Kotlin arrays and JNI temporary buffers are cleared. The in-memory native credential set is cleared at CHILD_SA establishment or destroyed at teardown. Browser history, Android input handling and immutable strings in callback parsing prevent guarantees of complete memory erasure.
4. Local auth uses EAP-MSCHAPv2. Remote auth requires PSK and a matching identity. Upstream ike_auth.c checks responder AUTH and enforces the configured peer before EAP processing. Peer certificate authentication is not an alternative in this profile. SAML TLS retains platform certificate and hostname verification.
5. Socket protection failure aborts setup. The native CHILD_UP event requires COND_AUTHENTICATED, a CHILD_SA and a successful TUN handoff. The Java adapter checks assigned addresses, CIDR routes and negotiated DNS coverage. Only then can the UI display SA establishment. Confirm data flow separately. No kill switch or automatic reconnect is provided.
6. Cancellation, revocation, timeout, CHILD_DOWN and errors trigger cleanup. The native engine owns the detached TUN descriptor. Fresh SSO is required after loss. Network switching, idle alarms, rekey and revocation need device validation.

### Compatibility boundaries

Reviewed Linux swanctl.py and fvl_gateway_vid_plugin.c at 1790ce17cb5d34a7e54c8605c9f3e508b400f442 against strongSwan 228782df3a1f6bace4fb3f1fa691fa88cec404ab. The SSO profile uses local EAP without a local PSK round. This avoids removing a generated initiator AUTH payload. The Android patch omits EAP_ONLY and message-ID synchronization notifications and disables MOBIKE and redirects. Android uses UDP 500 with NAT traversal and IPv4 transport.

The Linux plugin also uses FortiClient vendor IDs, private license notifications, a customized configuration request and split-include attributes. Alpha14 does not emulate licensing or vendor IDs. It requests INTERNAL_IP4_SUBNET and reads that attribute and unrestricted UNITY_SPLIT_INCLUDE from the authenticated configuration reply. A gateway requiring extensions can reject the exchange or supply a broader route than intended. Verify lab policy before sending traffic. IP ranges that cannot be represented exactly as CIDRs and port-specific destination policies fail setup.

Upstream references:
- https://github.com/strongswan/strongswan/tree/master/src/frontends/android
- https://gitlab.com/openconnect/openconnect
- https://developer.android.com/reference/android/net/VpnService

No root or proprietary FortiClient code is planned. No release is marked
stable until the first protocol has passed device and gateway tests.

### Setup diagnostics

During IKE_AUTH the native listener retains one status code for the current SA. It distinguishes a received rejection from the last observed EAP request or response. An outgoing message may still fail in transit. EAP Success alone never signals a usable tunnel. Only the existing authenticated CHILD_UP and interface checks can do that. The observer does not copy payload data, log identities or change packets.

### Split routing

When the remote selector is IPv4 /0, Android installs the union of validated IPv4 subnet and unrestricted Unity include records plus host routes to negotiated IPv4 DNS servers. The IPsec SA still has its original selectors. Traffic outside the installed routes can use the physical network. A narrower selector is retained unchanged. Unsupported masks, partial records and port-specific Unity restrictions abort setup.

Without split records the original negotiated routes apply, including full routes. Each connection builds a new plan. For the status label, Android merges the installed CIDR ranges independently for IPv4 and IPv6 and reports full coverage only when no gaps remain. The label never changes routes. Gateway names, profile names and XML route strings do not select the mode. Android may use VPN DNS for public names, and a missing address family may be blocked. Route coverage alone cannot prove internet reachability.

### Session dashboard

The native bridge counts bytes read from and written to the Android tunnel interface. One active engine owns the counters and resets them during creation. The dashboard samples counters with a monotonic clock while visible. These are inner IP bytes, not encrypted wire bytes or proof of delivery. The chart retains up to 60 samples. Configured proposals are shown separately from the assigned interface parameters.

### Saved profiles

Import validates the entire supported batch in memory. The app rewraps protected PSKs individually with a device-local key, then authenticates and encrypts the complete catalog before atomic replacement. Reopening reads the metadata and sealed keys without consulting the original document. Only the selected key is opened for the IKE handoff. Imported entries precede manual entries. A new XML batch replaces the imported section only.

### Profile options

The encrypted catalog accepts the original positive profile count and a versioned layout with header -2. Old entries receive the previous engine defaults. New writes retain the sealed keys and append validated options per profile. A typed integer array carries the IKE port, IKE and ESP lifetimes, DPD, NAT keepalive, MTU and fragmentation flag through JNI. DNS and route restrictions are checked in the Android builder. Native and Android versions must be built together.
