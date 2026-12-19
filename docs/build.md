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
APK as a workflow artifact when they pass. A debug APK is for testing,
not a signed production release. No Gradle wrapper is included yet.

For a local USB-connected test device (USB debugging enabled):

```sh
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The preview accepts a gateway and SAML port and checks the input locally.
It does not contact the gateway, request VPN consent or route traffic yet.
Unit tests use synthetic credentials and reserved example hostnames.
