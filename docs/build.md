# Build the development preview

Requirements: JDK 17, Gradle 8.13, Android SDK platform 36 and build tools
35.0.0. Set ANDROID_HOME to your SDK. The minimum Android version is 9
(API 28); this is a proposed baseline, subject to device testing.

Open the repository in Android Studio, or run with the specified Gradle
installation:

```sh
gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

The debug APK is located at app/build/outputs/apk/debug/app-debug.apk.
CI builds the same tasks for development commits and uploads the debug
APK as a workflow artifact after they pass and the APK signature is verified. A debug APK is for testing,
not a signed production release. Until a continuous development signing key is configured, fresh CI runners may produce different debug certificates. If an update fails due to a signing conflict, uninstall the old preview (this deletes its local data) before installing the new APK. Extract the ZIP first and open the APK directly. No Gradle wrapper is included yet.

For a local USB-connected test device (USB debugging enabled):

```sh
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Test SAML pre-authentication (alpha04)

Use an authorized lab FortiGate configured for IPsec IKEv2 with SAML:

1. Open the app and enter the gateway hostname and configured SAML port
   (default 1001). Tap **Test SAML sign-in**. The app contacts only the
   configured gateway over verified HTTPS. A private enterprise CA is not
   supported by this preview unless it is trusted by the platform app policy.
2. If the bootstrap succeeds, tap **Open sign-in browser**. Complete the
   normal identity-provider sign-in, including MFA if required.
3. Return to the app. **SAML callback received** means the callback format
   was accepted, not that SSO or a VPN tunnel has been independently verified.
   The diagnostic discards the returned token and username.
4. Test Cancel, certificate errors, an invalid port and a timed-out session.
   Do not share screenshots of browser URLs or credentials, as the external
   browser may retain callback URLs in its history. Closing the app or
   process termination can end the test.

No VpnService consent or routing is performed. Unit tests use synthetic
credentials, reserved example hostnames and local TLS/loopback servers only.
Alpha04 explicitly uses HTTP/1.1 and tests the literal request target,
fixed-length form body, certificate validation and no automatic replay. The diagnostic is not a production VPN.

An error prefix such as DNS, TCP_CONNECT, TLS_CERT, TLS_HANDSHAKE, TIMEOUT, HTTP_EOF, or HTTP_PROTOCOL identifies the failed stage without exposing secrets. Keep TLS verification enabled.

For a bug report, provide the app version, Android version, FortiOS version,
SSO provider, and the exact redacted app status. Never include browser URLs,
UIDs, token IDs, PSKs, or passwords.
