# Build Alpha14

Use Linux, JDK 17, Gradle 8.13, Android platform 36, build tools 35.0.0 and NDK 27.3.13750724. Set ANDROID_HOME to the SDK. The CI workflow lists the host packages. No Gradle wrapper is included. Use dedicated disposable dependency directories because upstream generation and the Android patch modify them.

```bash
set -e
export ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/27.3.13750724"
mkdir -p .native-deps
for pair in strongswan:228782df3a1f6bace4fb3f1fa691fa88cec404ab openssl:938b2b47eb2a7c2d12fd0f23aa14b560249883ca; do
  name=${pair%:*}
  dir=.native-deps/$name
  git init "$dir"
  git -C "$dir" fetch --depth=1 "https://github.com/$name/$name.git" "${pair#*:}"
  git -C "$dir" checkout --detach FETCH_HEAD
done
bash native/strongswan/build-native.sh .native-deps/strongswan .native-deps/openssl app/build/strongswan
gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
apk=app/build/outputs/apk/debug/app-debug.apk
tools="$ANDROID_HOME/build-tools/35.0.0"
"$tools/apksigner" verify --verbose --print-certs "$apk"
"$tools/aapt" dump badging "$apk"
"$tools/zipalign" -c -P 16 4 "$apk"
python3 native/strongswan/verify-apk.py "$apk"
sha256sum "$apk"
```

The native script checks both commits, applies the bridge patch, and checks ELF architectures and 16 KiB alignment. On the same prepared dependency trees, set REUSE_GENERATED=1 for an incremental native rebuild. Gradle clean removes app/build/strongswan. Rebuild it before assembling. The debug certificate is local to the builder.

# Authorized device test

1. Use an Android 9+ ARM64 phone or x86_64 emulator and a lab FortiGate with PSK gateway authentication, EAP-MSCHAPv2, UDP 500/4500, a virtual IP and reachable negotiated DNS. Confirm the intended IKE gateway ID and routing policy with the administrator. Do not test with sensitive traffic.
2. Install the APK using Android's package installer or `adb install -r "$apk"`. The package retains the .alpha05 suffix for in-place upgrades and can coexist with Alpha04. Android allows only one active VPN per profile. Use a dedicated test profile if another VPN is required.
3. Open **Configure VPN**, select **FortiGate IKEv2 / IPsec** and choose **Manual entry**. Enter the gateway host and SAML port. Enter the VPN group name in **Local ID** if required. Leave it empty to use the bootstrap UID as before. Use an explicit manual responder ID only when required by the administrator. Tap **Connect**, grant VPN consent and supply any missing profile key if prompted, complete browser MFA and return within 60 seconds of the callback.
4. Verify authenticated IKE and CHILD_SA on the FortiGate. Confirm Android shows the VPN. Test an internal IP and an internal DNS name. Confirm bidirectional traffic counters increase, inspect split or default routes and check IPv6 and DNS behavior. The status text alone cannot confirm protected traffic.
5. Disconnect from the app and notification in separate runs. Confirm routes, DNS and SAs are removed. Test cancellation before callback, denied consent, wrong PSK, wrong peer ID, expired sign-in and network changes. No failure should show successful establishment.
6. Share only the fixed app status, Android and FortiOS versions and the failing stage. Do not share URLs, tokens, UIDs, passwords, keys, private hosts, packet dumps or raw logs.

Alpha14 allows screenshots of the profile and status. The PSK dialog is protected. Redact gateway details and identities before sharing screenshots. External browser and organization policies can independently restrict screenshots.

An IKE_SA_INIT timeout occurs before the gateway sees the Local ID. Check UDP 500 and the gateway IKE listener. A later timeout can involve NAT traversal on UDP 4500, gateway policy or authentication. A timeout alone cannot identify a wrong PSK or Local ID.

## Alpha14 profile selection

Manual entry defaults to AES-256-CBC and SHA-256, with PRF-SHA256 and DH 20 (ECP384) for IKE, and PFS group 14 (MODP2048) for ESP. With IKEv2 the first CHILD_SA normally derives keys from the IKE exchange. The separate ESP group applies when negotiating a new CHILD_SA or rekeying. Select Automatic to use the previous defaults. Both modes request virtual addresses and DNS via IKEv2 Mode Config.

Choose **Import XML** for a trusted Linux-compatible VPN XML document. For protected profiles enter the XML password once before profile selection. Keep the app open during verification. A wrong password or damaged protected key aborts the batch without replacing the previous profiles. Check the count, skipped positions and gateway before signing in. Select another profile from the home list to change connections without importing again.

After SAML the app continues automatically for an unlocked profile. Standard XML requires manual PSK entry. The app ignores plaintext and vendor-encrypted keys and cannot read a fully encrypted export. Use **Settings → Clear saved profiles** to delete stored profiles and keys.

The importer supports up to 200 IKEv2 SAML PSK connections in an 8 MiB UTF-8 or BOM-marked UTF-16 file. Incompatible profiles are skipped by position. Each phase accepts up to 32 ordered AES128, AES192 or AES256 CBC proposals with SHA256, SHA384 or SHA512 and groups 14–16 or 19–21. Imported legacy SHA1 proposals are supported when explicitly listed. Prefer SHA256 or stronger. PFS can be disabled in XML. Other settings such as lifetimes, MTU, DPD and fragmentation keep Android defaults. Scripts, routes and certificate exceptions are never imported. Do not share the XML or password.

For imports, select a profile and tap **Connect**. The verified direct HTTPS IPv4 address is used automatically when available. No claimed peer ID is adopted. Only use trusted gateways because a full policy may carry all internet traffic.

Test a split profile, a full profile and then a split profile again without restarting. Compare the displayed mode for each address family against the expected policy. Check an internal IP, an internal hostname, a public site and the expected public egress using an approved service. Disconnect and verify normal connectivity.

Verify the external browser returns to the app after a valid callback. If the browser blocks automatic navigation, tap **Return to Open40VPN** or switch back manually. Opening the return link by itself must never start a connection. Check **More Details** for the assigned address, routes and VPN DNS. Compare the traffic counters before and after using a VPN-only resource. Do not share unredacted details.

### Reopening saved profiles

After upgrading from Alpha12, import once. Select a non-default entry from the single-line picker, connect, disconnect, force-stop and reopen. Verify the same profile is selected and no XML or PSK prompt appears. Check SAML and MFA independently. Repeat after a reboot and after adding a manual entry. On a test device confirm wrong import passwords leave previous profiles unchanged, replacing an XML batch preserves manual entries and clearing all profiles restores Configure VPN. Keep the original XML available for recovery.

### Alpha14 manual profiles and management

Install over Alpha13 to keep the same Android Keystore entry. Before modifying a real profile, use the three-dot menu beside the selector and choose **Duplicate**. Save a copy, then select **Edit** to review its settings. Verify the original is unchanged. The copy belongs to the manual section, so it survives another XML import. Editing an imported entry in place preserves its imported status. A later XML import replaces those entries. **Delete** asks for confirmation and removes only the selected profile. Deleting the last profile returns to Configure VPN.

In **Configure VPN → FortiGate IKEv2 / IPsec → Manual entry**, enter a name, gateway and SAML port. The IKE UDP port is the initial destination port. NAT traversal remains enabled for the Android userspace transport. IKEv2, Mode Config, browser SAML, EAP and PSK gateway authentication are fixed for this VPN type.

* Use **Enter PSK on save** to store a new key in a protected dialog. Otherwise a profile without a key prompts at first connection. A saved key is reused only for the same gateway, SAML and IKE ports, Local ID and Remote ID. Changing an identity or endpoint requires a fresh key.
* Turn off **Automatic proposals** to select AES-CBC and integrity pairs. Add pairs and move preferred entries up. Select the DH groups in priority order. Phase 2 allows PFS to be disabled. Lifetimes are in seconds. Rekeying starts before expiration.
* In **Advanced**, zero disables periodic DPD or NAT keepalives. MTU is in bytes. Blank DNS uses the gateway. A custom DNS list must contain only IPv4 addresses covered by the VPN. Automatic routing uses negotiated routes. Require full and Require split reject mismatches before activating the Android interface. They do not expand or narrow the gateway's policy.

For device validation use a test copy. Reopen after saving, verify each value, test both matching and intentionally mismatched route requirements, then remove the copy. Check internal DNS and traffic again with the original profile. Confirm nonstandard ports and rekey behavior with the gateway administrator.

Use **☰ → Exit** to close the app and remove the task from Recents. During a connection, sign-in, import or profile edit, first test Cancel and then confirm Exit. Verify that the VPN notification and tunnel go away and saved profiles remain after relaunch.
