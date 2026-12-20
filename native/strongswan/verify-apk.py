#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the native payload and JNI exports of the APK produced by Gradle."""
from pathlib import Path
import os
import subprocess
import sys
from zipfile import ZipFile

apk = Path(sys.argv[1])
libdir = Path("app/build/strongswan/libs")
nm = Path(os.environ["ANDROID_NDK_ROOT"]) / "toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
methods = (
    "CharonVpnService_initializeCharon",
    "CharonVpnService_initiate",
    "CharonVpnService_tunnelBytes",
    "CharonVpnService_deinitializeCharon",
    "NetworkManager_networkChanged",
    "Scheduler_executeJob",
)
with ZipFile(apk) as package:
    for abi in ("arm64-v8a", "x86_64"):
        for name in ("strongswan", "charon", "ipsec", "androidbridge"):
            lib = libdir / abi / f"lib{name}.so"
            if package.read(f"lib/{abi}/{lib.name}") != lib.read_bytes():
                raise SystemExit(f"Unexpected library contents for {lib}")
        exports = subprocess.check_output(
            [nm, "-D", "--defined-only", libdir / abi / "libandroidbridge.so"], text=True
        ).split()
        for method in methods:
            if f"Java_org_strongswan_android_logic_{method}" not in exports:
                raise SystemExit(f"Missing JNI entry point on {abi}: {method}")
        if "JNI_OnLoad" not in exports:
            raise SystemExit(f"Missing JNI_OnLoad on {abi}")
        print(f"{abi} matches the native build and exports the JNI entry points")
