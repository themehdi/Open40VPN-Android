# Security

This repository is experimental. Alpha14 has not passed live tunnel validation.
For security issues use the repository's private vulnerability reporting
feature if enabled, or contact the maintainer privately. Do not post real
VPN URLs containing SAML queries, token IDs, PSKs, passwords or employer
network details to public issues.

The diagnostic uses platform certificate and hostname
validation, does not automatically follow HTTPS bootstrap redirects, restricts the
start URL to the configured gateway, binds the callback listener to IPv4 loopback
only, and does not persist or log callback credentials. A per-installation UID
is stored in private preferences. The external browser may retain authentication
URLs in its own history; never share those URLs. No insecure TLS option is planned. Callback parsing
alone is not authentication; the IKE peer must validate the token and
authenticate itself. Alpha14 uses a PSK-authenticated strongSwan peer. Use a high-entropy lab key and enter it only on the device. Never send secrets or raw logs in an issue. Do not deploy for traffic protection until the device and gateway tests pass.

Alpha14 accepts user-selected XML. Confirm its source and the intended gateway
before starting SSO. The Linux ENC40 envelope authenticates the key payload
only. It does not bind the PSK to the XML gateway or profile name. The file
stays under the control of the selected document provider. The app saves profile settings and PSKs in a private encrypted file excluded from backups. A non-exportable Android Keystore AES key protects the catalog and separately protects each PSK using AES-GCM with fresh nonces and distinct associated data. The selection index is stored separately. The XML file, its password and SAML credentials are not copied into the catalog.

No fingerprint or device PIN prompt is required by this key. Anyone able to use the unlocked app can initiate a connection, subject to gateway authentication. Keystore protection cannot prevent abuse by a compromised app process. Clear saved profiles in Settings before handing off a device. Losing the key, clearing app data or uninstalling requires a fresh import. Never commit real profiles or exported XML.

The browser return link only brings the application to the foreground. It contains no authentication data. The app ignores incoming link data and still requires the one-shot loopback callback. The connection details screen displays private network information. Redact it before sharing.

Profile copies retain the protected key only within the same gateway and identity scope. A profile with a different host, port or ID requires a new key. Deletion removes the entry from the app catalog. The original XML remains under the document provider's control.
