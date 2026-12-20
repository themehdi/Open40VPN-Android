# Open40VPN Android privacy

Open40VPN connects to the VPN gateway you choose. The app sends the gateway a locally generated installation identifier for sign-in. The external browser handles your identity provider and MFA. Browser history, cookies and server logs are controlled by the browser and the organizations operating those services. The app uses the returned credential in memory to authenticate the VPN.

The app stores profiles and pre-shared keys encrypted on this device using Android Keystore. It retains the selected profile index and installation identifier locally. It does not save import passwords or callback tokens. The original XML stays with your document provider. Clear saved profiles in Settings to remove the local catalog and encryption key. Clear app storage to reset the installation identifier. Deleting app data does not delete the original XML or information retained by gateways and identity providers.

Android VPN permission allows the app to handle IP traffic. Depending on the negotiated routes, some or all traffic travels through your VPN gateway. VPN DNS may handle public names. The gateway operator can observe traffic and DNS requests according to its configuration. Traffic counters are computed locally. Open40VPN has no advertising or analytics service. The app does not provide a kill switch. After disconnection the device can resume using its regular network.

For privacy questions contact the maintainer through the [project](https://github.com/themehdi/Open40VPN-Android). Never post VPN credentials or private network details publicly.

## Gateway latency

Opening the profile picker, returning to it or tapping **Refresh** checks saved gateways. This can resolve hostnames and expose your network IP to the gateways before you connect. The app tries ICMP first. If there is no usable reply, it times a TCP connection to the configured SAML port without sending credentials or application data. Results stay in memory. Measurements are estimates and do not predict throughput.
