# Security

This repository is experimental. It does not yet establish a VPN tunnel.
For security issues use the repository's private vulnerability reporting
feature if enabled, or contact the maintainer privately. Do not post real
VPN URLs containing SAML queries, token IDs, PSKs, passwords or employer
network details to public issues.

The first integration must retain platform certificate and hostname
validation, restrict bootstrap redirects to the configured gateway,
bind the callback listener to loopback only, and avoid persisting or logging
authentication secrets. No insecure TLS option is planned. Callback parsing
alone is not authentication; the IKE peer must validate the token and
authenticate itself. Do not deploy until the device and gateway tests pass.
