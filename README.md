# Open40VPN for Android

Open40VPN is an independent Android client for FortiGate IKEv2/IPsec using external-browser SAML, EAP-MSCHAPv2 and gateway PSK authentication. It supports Android 9 and newer on ARM64 and x86_64.

## Getting started

1. Obtain the signed APK from the project's GitHub Releases when available. Check the certificate and SHA-256 fingerprint. Android may request installation permission and Google Play Protect scanning.
2. Tap **Configure VPN** and choose FortiGate IKEv2. Import a trusted XML file or add a manual profile. The distribution package is separate from the test builds and requires a one-time setup.
3. Check the gateway, tap **Connect**, approve Android VPN consent and complete SAML in your browser. Use **Return to Open40VPN** if your browser does not return automatically.
4. Verify the intended routes and DNS in **More Details**. A full profile may carry all internet traffic. Use **Disconnect** when finished.

Only use trusted profiles. This is an early release candidate. Device tests on the development builds do not establish production security. There is no kill switch or automatic reconnection.

- [Privacy](docs/privacy.md)
- [Release and signing](docs/release.md)
- [Architecture and roadmap](docs/architecture.md)
- [Build and test](docs/build.md)
- [Security](SECURITY.md)
- [License and attribution](NOTICE)

The [Linux project](https://github.com/themehdi/Open40VPN) remains separate. Open40VPN is not affiliated with Fortinet.
