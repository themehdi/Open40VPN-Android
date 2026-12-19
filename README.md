# Open40VPN for Android

An independent, native Android client for FortiGate-compatible VPNs. The first milestone is IKEv2/IPsec with external-browser SAML/SSO, followed by FortiGate SSL VPN with SAML and standard IKEv2.

**Development preview (0.1.0-alpha01).** The app currently validates gateway profiles. The protocol module implements the SAML bootstrap request, redirect validation and callback decoding; the Android browser session and VPN engine are not integrated. Do not use this preview to protect network traffic.

- [Architecture and roadmap](docs/architecture.md)
- [Build and test](docs/build.md)
- [Security](SECURITY.md)
- [License and attribution](NOTICE)

The [Linux project](https://github.com/themehdi/Open40VPN) remains separate. Open40VPN is not affiliated with Fortinet.
