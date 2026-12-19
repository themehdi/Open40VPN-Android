# Security

This repository is experimental. It does not yet establish a VPN tunnel.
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
authenticate itself. No VPN engine is integrated. Do not deploy for traffic protection until the device and gateway tests pass.
