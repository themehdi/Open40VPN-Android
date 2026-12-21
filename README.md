# Open40VPN for Android

Open40VPN is an independent, open-source VPN client for FortiGate IKEv2/IPsec. Sign in through your browser using your organization’s SAML single sign-on and MFA.

**[Download the signed APK · v1.2](https://github.com/themehdi/Open40VPN-Android/releases/download/v1.2/Open40VPN-1.2.apk)** · [Release notes and signing certificate](https://github.com/themehdi/Open40VPN-Android/releases/tag/v1.2)

Requires Android 9 or later on ARM64 or x86_64. This release supports IKEv2/IPsec with SAML and a pre-shared key (PSK). SSL VPN is not supported.

Install the full APK directly on a new device or update the official 1.1 or 0.1.0 app in place to keep your profiles.

## Mobile data in 1.2

Automatic gateway identification now handles supported cellular NAT64 networks after SAML sign-in. The app keeps certificate and gateway identity checks in place. If you switch between Wi-Fi and mobile data and the tunnel drops, reconnect on the new network.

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

SHA-256 for `Open40VPN-1.2.apk`

```text
cd78fb1795e318958e265a8a813a42c7289804d3474ab80db8a275754b539dcc
```

## Project

- [Release source](https://github.com/themehdi/Open40VPN-Android/tree/v1.2) · [Build and signing instructions](https://github.com/themehdi/Open40VPN-Android/blob/v1.2/docs/release.md)
- [Android development branch](https://github.com/themehdi/Open40VPN-Android/tree/ike-integration) · [Report an issue](https://github.com/themehdi/Open40VPN-Android/issues)
- [Open40VPN for Linux](https://github.com/themehdi/Open40VPN) is maintained separately.

Maintained by [Mehdi](https://github.com/themehdi) · GPL-3.0-or-later
