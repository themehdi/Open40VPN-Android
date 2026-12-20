# Open40VPN 0.1.0 distribution

The release application ID is `io.github.themehdi.open40vpn`. The debug package retains `.android.alpha05`. The release must be configured once even on a device with an alpha installed. No app data or signing keys are transferred between packages. Android allows one active VPN per user profile.

## Build

Follow [the native setup](build.md) before running these tasks with JDK 17 and Gradle 8.13.

```sh
gradle :app:testDebugUnitTest :app:testReleaseUnitTest :app:lintRelease :app:assembleRelease :app:bundleRelease
apk=app/build/outputs/apk/release/app-release-unsigned.apk
python3 native/strongswan/verify-apk.py "$apk"
"$ANDROID_HOME/build-tools/35.0.0/zipalign" -c -P 16 4 "$apk"
"$ANDROID_HOME/build-tools/35.0.0/aapt" dump badging "$apk"
```

Release signing happens offline. Keep secrets and signing keys outside the repository, screenshots, shell history, chats and CI logs. The unsigned APK and AAB are build inputs, not end-user downloads.

## Windows signing

Use a trusted Windows account and JDK 17 with Java on PATH. Extract the signing kit before running Sign-Windows.cmd. Verify the ZIP hash received from the maintainer. The kit contains the unsigned APK, its SHA-256 digest, the signing sources and the unmodified Apache-2.0 library com.android.tools.build:apksig:8.13.2 from Google Maven. The JAR SHA-256 is c070ed1394629d74641aa0906f60b2ffa1ee77e6366a1f93437f59717b1aeb89.

For the first release only, type CREATE. Generate a unique long password in a password manager and enter it when prompted. Keytool stores the app signing key in `%USERPROFILE%\Open40VPN-signing\Open40VPN-release.p12`. Keep two encrypted offline backups and preserve the password separately. The key belongs to the publisher. For every update use the same key and verify the certificate fingerprint. If the tool offers to create a new key unexpectedly, cancel and restore your backup.

After VERIFIED, test the signed APK on an Android phone. Check the launcher label, Android VPN consent, profile persistence, external sign-in and return, split and full routing, DNS, counters, disconnect and Exit. Verify the APK contents match the unsigned build and confirm the public certificate fingerprint separately. Never publish the kit or keystore.

## GitHub

Publish only the signed APK, its SHA-256 checksum, public certificate fingerprint, release notes and corresponding source from the reviewed public commit. Include license notices and corresponding native source and build scripts. Verify the release tag, CI and actual downloads. Keep private profiles, exported data, keys and historical local fixtures out of public source. No GitHub workflow needs the private key.

## Later Google Play enrollment

Use the same package and opt to supply the existing app signing key when setting up Play App Signing. Follow the encrypted export procedure provided by Play Console. Keep the original offline for GitHub releases. Register a separate upload key for signing app bundles. Compare the Play app signing certificate with the GitHub certificate and increase versionCode for each update. Check current developer verification, privacy policy, Data safety, VPN service, foreground service and testing requirements before distribution.

- [Android app signing](https://developer.android.com/studio/publish/app-signing)
- [Developer verification](https://developer.android.com/developer-verification)
- [Google Play Protect](https://support.google.com/googleplay/answer/2812853)
- [VPN service requirements](https://support.google.com/googleplay/android-developer/answer/12564964)
