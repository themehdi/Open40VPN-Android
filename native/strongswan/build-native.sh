#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [[ $# != 3 ]]; then
  echo "Usage: $0 <strongSwan source> <OpenSSL source> <output directory>" >&2
  exit 2
fi

ss="$(realpath "$1")"
ssl="$(realpath "$2")"
mkdir -p "$3"
out="$(realpath "$3")"
: "${ANDROID_NDK_ROOT:?Set ANDROID_NDK_ROOT to the installed NDK}"
ndk="$(realpath "$ANDROID_NDK_ROOT")"
export ANDROID_NDK_ROOT="$ndk"
required_ss=228782df3a1f6bace4fb3f1fa691fa88cec404ab
required_ssl=938b2b47eb2a7c2d12fd0f23aa14b560249883ca

test "$(git -C "$ss" rev-parse HEAD)" = "$required_ss"
test "$(git -C "$ssl" rev-parse HEAD)" = "$required_ssl"
grep -Eq '^Pkg.Revision = 27\.3\.13750724$' "$ndk/source.properties"
test -x "$ndk/ndk-build"

jni="$ss/src/frontends/android/app/src/main/jni"
export OPENSSL_SRC="$ssl"
export NO_DOCKER=1
export ABIS="arm64-v8a x86_64"
export MIN_SDK=28
patch="$(realpath "$(dirname "$0")/android.patch")"
if [[ ${REUSE_GENERATED:-0} == 1 ]]; then
  test -f "$ss/Android.common.mk"
  for abi in $ABIS; do test -s "$jni/openssl/$abi/libcrypto.a"; done
else
  (cd "$ss" && ./autogen.sh && ./configure && make -j2 dist)
  "$ss/src/frontends/android/openssl/build.sh"
fi
if ! git -C "$ss" apply --reverse --check "$patch" 2>/dev/null; then
  git -C "$ss" apply "$patch"
fi
git -C "$ss" diff --no-ext-diff HEAD | cmp - "$patch"
git -C "$ssl" diff --quiet HEAD

"$ndk/ndk-build" -j2 \
  NDK_PROJECT_PATH="$ss/src/frontends/android/app/src/main" \
  APP_BUILD_SCRIPT="$jni/Android.mk" \
  NDK_APPLICATION_MK="$jni/Application.mk" \
  APP_PLATFORM=android-28 \
  APP_ABI="$ABIS" \
  APP_SUPPORT_FLEXIBLE_PAGE_SIZES=true \
  strongswan_USE_BYOD= \
  NDK_OUT="$out/obj" \
  NDK_LIBS_OUT="$out/libs"

python3 - "$out/libs" "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf" <<'PY'
import pathlib
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
readelf = sys.argv[2]
required = ("libstrongswan.so", "libcharon.so", "libipsec.so", "libandroidbridge.so")
for abi, machine in (("arm64-v8a", "AArch64"), ("x86_64", "Advanced Micro Devices X86-64")):
    for library in required:
        path = root / abi / library
        if not path.is_file():
            raise SystemExit(f"Missing {abi}/{library}")
        header = subprocess.check_output([readelf, "-h", str(path)], text=True)
        if machine not in header:
            raise SystemExit(f"Wrong ELF architecture: {abi}/{library}")
        segments = subprocess.check_output([readelf, "-lW", str(path)], text=True)
        alignments = [int(line.split()[-1], 16) for line in segments.splitlines()
                      if line.strip().startswith("LOAD ")]
        if not alignments or min(alignments) < 0x4000:
            raise SystemExit(f"Insufficient PT_LOAD alignment: {abi}/{library}, {alignments}")
        print(f"{abi}/{library}: {path.stat().st_size} bytes; LOAD alignment >= 16 KiB")
PY
