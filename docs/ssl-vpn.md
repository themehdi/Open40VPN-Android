# FortiGate SSL VPN with browser SAML or direct login

Android client for SSL VPN tunnel mode. This path is independent of IPsec. The gateway must support the selected login method, tunnel access and a trusted HTTPS certificate for the configured host. A web-only portal is insufficient.

## Device test

1. Open **Configure VPN → FortiGate SSL VPN** and check **Enable Single Sign-On (SAML)**.
2. Enter the portal hostname. An optional single realm path is accepted. Set the SSL port used by the portal. Leave the realm blank unless your administrator supplied one. Match the local callback port with the FortiGate external browser configuration (default 8020).
3. Save, reopen the app and select the SSL profile. Tap **Connect**, allow Android VPN access and sign in through the browser. Approve only a sign-in you initiated. If the browser does not return automatically, switch back manually.
4. Verify the assigned address, DNS and routes in **More Details**. Test an internal resource by IP and by name, verify traffic counters and check expected public internet access. Test a split and a full IPv4 portal separately.
5. Disconnect. Cancel during login and during negotiation. Recheck a saved IKEv2 profile. Test Wi-Fi and cellular separately.

Report only the failure stage and software versions. Never share a browser URL, cookie, SAML ID, exported profile or unredacted network details.

## Implementation

The SSL profile stores its realm and local port in the encrypted profile catalog. Existing IKE catalogs remain readable. Older builds cannot read a catalog containing SSL profiles. The current XML importer handles IPsec profiles only.

The browser opens the gateway's /remote/saml/start endpoint. The gateway redirects to a dedicated IPv4 loopback listener using its configured port. This protocol does not supply an app-generated state parameter. A local callback is untrusted and cannot establish a VPN. The app exchanges the one-use ID over verified HTTPS at the configured gateway, then requests the tunnel XML directly. HTTP redirects are never followed during this exchange. The portal cookie stays in memory. Disconnect closes the local tunnel and does not sign the user out of the browser or identity provider.

The TLS transport uses protected sockets. Outbound PPP uses full address and control fields (FF 03) without header compression. PPP negotiates LCP and IPCP inside FortiGate frames. The app requires a matching IPv4 assignment, usable VPN DNS, routing configuration and an established Android VPN interface before reporting an active tunnel. This implementation supports IPv4 over TCP/TLS with IPv4 network routes. It does not implement DTLS, IPv6 payloads, host checks, extra PPP authentication, custom CA exceptions, reconnect or a kill switch.

Protocol reference: [openfortivpn source](https://github.com/adrienverge/openfortivpn/tree/b6eb45f40dca78781540d593b8004e5072062b81/src), particularly http_server.c, http.c, tunnel.c and io.c. The Android implementation does not invoke desktop pppd.

## Direct login

Select **Configure VPN → FortiGate SSL VPN** and leave **Enable Single Sign-On (SAML)** unchecked. Enter the gateway as
`vpn.example.org/staff` or use `vpn.example.org` and enter `staff` in Realm.
Conflicting realms are rejected. Select the SSL port, save and connect.
By default, the secure Android dialog prompts for credentials on each connection.
To opt in, edit the direct profile, check **Save username and password**, tap
**Save profile**, then enter the login in the secure dialog. Uncheck and save to
remove it. Switching to SAML and saving also removes the login.
When FortiGate advertises `tokeninfo=ftm_push`, the app submits one `ftmpush=1`
request and waits up to 90 seconds for the gateway response within the overall
three-minute connection deadline. FortiToken Mobile handles the notification.
Approve only a sign-in you initiated. Denial or timeout ends the attempt.
Other supported token challenges prompt for a one-time code. Formatted codes
can contain spaces and localized decimal digits. Interactive HTML forms and
password changes are unsupported.
There is no embedded WebView. SAML profiles continue to use the external browser.

The encrypted catalog records the login method and optionally a separately
encrypted login scoped to the host, port and realm. MFA codes are never saved.
Builds before alpha23 cannot read catalogs with saved logins.
Earlier builds cannot read a catalog containing direct login profiles.
Like OpenConnect 9.12 (fortinet.c), the client requests /remote/fortisslvpn_xml
without loading the web index or legacy HTML page. The gateway must authorize
the configuration request. A denial or redirect stops setup.
The session ID and credential exchanges are never explicitly retried.

## Split routing and DNS

When every advertised resolver is public IPv4 and outside the split routes,
the app assigns local DNS aliases in the TUN. It relays Android UDP DNS to
those exact FortiGate resolvers using protected sockets on the physical network.
Truncated replies trigger TCP to the same resolver. Direct TCP queries to the
local aliases and DNS-over-TLS on the aliases are unsupported. For mixed,
private or covered resolver sets, full tunnels, or no free aliases, the app
keeps DNS inside the tunnel. The old device DNS checkbox is ignored on upgrade.

Check More Details for the actual upstream addresses and path. Compare an
uncached lookup and an internal service by IP. A ping to a public resolver
tests routing, not whether DNS answers. Direct DNS does not count as PPP traffic.
