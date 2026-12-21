# Open40VPN for Android

Open40VPN is an independent FortiGate VPN client for Android 9 and newer on ARM64 and x86_64. Version 1.3 supports IKEv2/IPsec with browser SAML and [SSL VPN](docs/ssl-vpn.md) with browser SAML or username and password.

## Getting started

1. Download the signed APK from [GitHub Releases](https://github.com/themehdi/Open40VPN-Android/releases/latest). Android may request installation permission and Google Play Protect scanning.
2. Choose **Configure VPN**. For IKEv2, import a trusted XML file or add a manual profile. For SSL VPN, enter your gateway, port and optional realm. Enable **Single Sign-On (SAML)** for browser login or leave it unchecked for password login. Saving a password is optional.
3. Verify the gateway, tap **Connect** and grant Android VPN permission. Complete the requested sign-in. Approve only FortiToken requests you initiated.
4. Check routes and DNS under **More Details**. In split mode, public DNS outside the VPN routes can travel directly to the gateway-specified resolvers. See [privacy](docs/privacy.md). Test an internal service before relying on the connection.

Open the profile list to compare gateway latency. **Lowest** highlights the shortest measured response without reordering profiles. **Refresh** repeats the check. A missing reply does not rule out a successful VPN connection.

Only use trusted profiles. Device tests on the development builds do not establish production security. There is no kill switch or automatic reconnection.

- [Privacy](docs/privacy.md)
- [Release and signing](docs/release.md)
- [Architecture and roadmap](docs/architecture.md)
- [Build and test](docs/build.md)
- [Security](SECURITY.md)
- [License and attribution](NOTICE)

The [Linux project](https://github.com/themehdi/Open40VPN) remains separate. Open40VPN is not affiliated with Fortinet.
