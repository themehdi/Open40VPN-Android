# Open40VPN for Android

Open40VPN is an independent, open-source VPN client for FortiGate IKEv2/IPsec. Sign in through your browser using your organization’s SAML single sign-on and MFA.

**[Download the signed APK · v1.1](https://github.com/themehdi/Open40VPN-Android/releases/download/v1.1/Open40VPN-1.1.apk)** · [Release notes and signing certificate](https://github.com/themehdi/Open40VPN-Android/releases/tag/v1.1)

Requires Android 9 or later on ARM64 or x86_64. This release supports IKEv2/IPsec with SAML and a pre-shared key (PSK). SSL VPN is not supported.

Install the full APK directly on a new device or update the official 0.1.0 app in place to keep your profiles.

## Compare gateway latency

Open the profile picker to see response times in milliseconds. **Lowest** highlights the shortest response without changing the order or your selection. Tap **Refresh** to check again. The app tries ICMP ping first, then a TCP connection to the configured SAML port if needed. These checks contact saved gateways without sending credentials. No reply does not mean the VPN is unavailable.

## App preview

![Open40VPN for Android showing Configure VPN and About side by side](docs/screenshots/android-preview.png)

The active tunnel and connection details below use fictional network settings.

![Company VPN dashboard with live traffic and example tunnel addresses, DNS and routes](docs/screenshots/connection-preview.png)

## Connect for the first time

1. Download and open the APK. Android may ask for permission to install from your browser or offer a Play Protect scan.
2. Open **Open40VPN → Configure VPN** and choose FortiGate IKEv2. Import a trusted XML file or enter the settings supplied by your VPN administrator. For a protected file, enter the import password when prompted.
3. Verify the gateway, select a profile and tap **Connect**. Approve Android’s VPN request and complete sign-in in your browser. If the browser stays open, tap **Return to Open40VPN** or switch back to the app.
4. Open **More Details** to check the tunnel address, routes and DNS. Test an internal resource, then tap **Disconnect** when finished.

If you used an alpha build, configure your profiles once in the release app. The two apps store their data separately.

## Routing and privacy

Open40VPN applies the routes negotiated with the gateway automatically. A split tunnel sends only selected destinations through the VPN. A full tunnel can carry all internet traffic. This version has no kill switch or automatic reconnection.

Saved profiles and PSKs are encrypted using Android Keystore. Never include profile files, passwords, PSKs, sign-in links or private network details in public issues.

## Verify the download

SHA-256 for `Open40VPN-1.1.apk`

```text
d2a981431f8c851c3f0c2ab3f7b3392dc99a4ba5373dee71bc1cf641446daa8f
```

## Project

- [Release source](https://github.com/themehdi/Open40VPN-Android/tree/v1.1) · [Build and signing instructions](https://github.com/themehdi/Open40VPN-Android/blob/v1.1/docs/release.md)
- [Android development branch](https://github.com/themehdi/Open40VPN-Android/tree/ike-integration) · [Report an issue](https://github.com/themehdi/Open40VPN-Android/issues)
- [Open40VPN for Linux](https://github.com/themehdi/Open40VPN) is maintained separately.

Maintained by [Mehdi](https://github.com/themehdi) · GPL-3.0-or-later
