plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "io.github.themehdi.open40vpn.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.themehdi.open40vpn"
        minSdk = 28
        targetSdk = 36
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        versionCode = 15
        versionName = "0.1.0"
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".android.alpha05"
            versionNameSuffix = "-alpha14"
        }
        release {
            isDebuggable = false
            isJniDebuggable = false
            // The distribution key stays outside Gradle and the source tree.
        }
    }

    sourceSets["main"].jniLibs.srcDir("build/strongswan/libs")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.84")
    implementation(platform("androidx.compose:compose-bom:2025.10.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.4")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.ui:ui")
    implementation("com.squareup.okhttp3:okhttp:5.3.2")
    testImplementation("com.squareup.okhttp3:mockwebserver:5.3.2")
    testImplementation("com.squareup.okhttp3:okhttp-tls:5.3.2")
    testImplementation("junit:junit:4.13.2")
}

// Keep JVM tests runnable without an NDK, but never ship a partial VPN APK.
tasks.matching { it.name == "mergeDebugNativeLibs" || it.name == "mergeReleaseNativeLibs" }.configureEach {
    val libs = layout.buildDirectory.dir("strongswan/libs")
    doFirst {
        for (abi in listOf("arm64-v8a", "x86_64")) {
            for (lib in listOf("strongswan", "charon", "ipsec", "androidbridge")) {
                check(libs.get().file("$abi/lib$lib.so").asFile.isFile) {
                    "Missing $abi/lib$lib.so. Build native/strongswan first (see docs/build.md)."
                }
            }
        }
    }
}
