# strongSwan Android native build experiment

This branch builds the upstream native libraries only. It does not bundle
the upstream app, publish binaries, implement FortiGate authentication, or
change the diagnostic APK.

Candidate source revisions, pinned to commits:

| Component | Release reference | Git commit |
| --- | --- | --- |
| strongSwan | Android 2.7.0 | `228782df3a1f6bace4fb3f1fa691fa88cec404ab` |
| OpenSSL | 3.5.10 (LTS) | `938b2b47eb2a7c2d12fd0f23aa14b560249883ca` |
| NDK | 27.3.13750724 | Upstream Android build version |

strongSwan's Android tag is 14 commits ahead of the 6.2.0 release and contains
that release commit, including its EAP server-authentication security fix.
Recheck upstream advisories before shipping any APK. OpenSSL 3.5.10 is a
security update dated December 1, 2026.

References:
- [strongSwan Android source](https://github.com/strongswan/strongswan/tree/228782df3a1f6bace4fb3f1fa691fa88cec404ab/src/frontends/android)
- [strongSwan Android build guide](https://docs.strongswan.org/docs/latest/os/androidVpnClientBuild.html)
- [strongSwan 6.2.0 release](https://github.com/strongswan/strongswan/releases/tag/6.2.0)
- [OpenSSL 3.5 release notes](https://www.openssl-library.org/news/openssl-3.5-notes/)

## Build acceptance

Use the upstream preparation and OpenSSL build scripts, then run ndk-build
with the upstream Android.mk, with BYOD disabled and API 28 as the minimum.
The first targets are arm64-v8a (real devices) and x86_64 (emulators).
Require libstrongswan, libcharon, libipsec and libandroidbridge for each ABI.
Inspect shared-library load-segment alignment (at least 16 KiB). This is
a build check only; shared libraries are not distributed by this workflow.
Retain upstream license texts and review dependency and source obligations
before publicly distributing combined binaries.

## Integration work after the build

- The upstream CharonVpnService uses JNI initializeCharon/initiate and a
  VpnService.Builder adapter. The native backend and userspace libipsec
  provide a TUN-based tunnel without root. Define an app-specific JNI boundary
  and lifecycle; do not import the upstream app's interface.
- At the selected revision, android_service.c configures EAP client auth and
  public-key gateway auth; android_creds.c stores SHARED_EAP. FortiGate IPsec
  SAML needs an explicit, verified remote-PSK authentication configuration
  plus EAP-MSCHAPv2 (installation UID and ephemeral token). Add scoped
  SHARED_IKE credential support only after reviewing identity matching,
  credential lifetime and cleanup. Never turn off responder authentication.
- Review each Linux compatibility-hook change individually against this
  strongSwan revision. The Linux hook modifies initial IKE_AUTH and traffic
  selectors; do not blindly copy it or bypass AUTH checks. Validate negotiated
  algorithms, authenticated peer, CHILD_SA and routing before declaring success.
- Use VpnService consent and foreground lifecycle, protect IKE transport
  sockets, and ensure disconnect/revocation cleans up routes, DNS, TUN,
  native threads and in-memory credentials. Test IPv6, network changes and
  split/full tunnel behavior on a physical Android device.
- No real gateway credential is required for the native build experiment.

The original Linux repository remains unchanged.
