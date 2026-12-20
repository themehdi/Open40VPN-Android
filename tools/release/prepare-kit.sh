#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/../.."
apk=app/build/outputs/apk/release/app-release-unsigned.apk
out=app/build/distribution
kit="$out/Open40VPN-Windows"
mkdir -p "$kit"
jar=$(find "${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1/com.android.tools.build/apksig/8.13.2" -name apksig-8.13.2.jar -print -quit)
echo "c070ed1394629d74641aa0906f60b2ffa1ee77e6366a1f93437f59717b1aeb89  $jar" | sha256sum -c -
cp "$jar" "$kit/"
cp tools/release/SignRelease.java "$kit/"
sed 's/\r*$//;s/$/\r/' tools/release/Sign-Windows.cmd > "$kit/Sign-Windows.cmd"
cp docs/release.md "$kit/README.txt"
cp LICENSE "$kit/"
unzip -p "$jar" LICENSE >"$kit/APKSIG-LICENSE.txt"
cp "$apk" "$kit/Open40VPN-unsigned.apk"
sha256sum "$apk" | cut -d' ' -f1 >"$kit/unsigned.sha256"
# Only include these specific files. Do not include keys or working directories.
python3 - "$kit" <<'PY'
from pathlib import Path
import sys, zipfile
kit = Path(sys.argv[1])
with zipfile.ZipFile(kit.with_suffix('.zip'), 'w', zipfile.ZIP_DEFLATED) as z:
    for name in ('apksig-8.13.2.jar', 'SignRelease.java', 'Sign-Windows.cmd', 'README.txt',
                 'LICENSE', 'APKSIG-LICENSE.txt', 'Open40VPN-unsigned.apk', 'unsigned.sha256'):
        z.write(kit / name, kit.name + '/' + name)
PY
sha256sum "$out/Open40VPN-Windows.zip"
