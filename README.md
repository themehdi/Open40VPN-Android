# Open40VPN for Android

An independent, native Android client for FortiGate-compatible VPNs. The first milestone is IKEv2/IPsec with external-browser SAML/SSO, followed by FortiGate SSL VPN with SAML and standard IKEv2.

**Development preview (0.1.0-alpha04).** The app can test the FortiGate IPsec SAML pre-authentication flow: HTTPS bootstrap, external browser and one-time loopback callback. It discards the returned credentials and cannot establish a VPN tunnel. Alpha04 uses explicit HTTP/1.1 for the bootstrap and tests the actual HTTPS request on a local server. Network errors remain redacted. Real FortiGate/Entra ID device validation is pending. Do not use this preview to protect network traffic.

- [Architecture and roadmap](docs/architecture.md)
- [Build and test](docs/build.md)
- [Security](SECURITY.md)
- [License and attribution](NOTICE)

The [Linux project](https://github.com/themehdi/Open40VPN) remains separate. Open40VPN is not affiliated with Fortinet.
