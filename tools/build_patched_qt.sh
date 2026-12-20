#!/bin/bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo 'Usage: bash tools/build_patched_qt.sh QTBASE_SOURCE_TAR_XZ NEW_OUTPUT_DIR' >&2
  exit 2
fi

project_dir=$(cd "$(dirname "$0")/.." && pwd -P)
archive_dir=$(cd "$(dirname "$1")" && pwd -P)
archive="$archive_dir/$(basename "$1")"
expected=cd837bb9fd631e20439a04eaa0c2f252f19ad92fdf5adf10229d0fbc2fab2d53
actual=$(shasum -a 256 "$archive" | awk '{print $1}')
if [ "$actual" != "$expected" ]; then
  echo 'QtBase source archive checksum mismatch.' >&2
  exit 1
fi

command -v ninja >/dev/null
mkdir "$2"
output_dir=$(cd "$2" && pwd -P)
tar -xJf "$archive" -C "$output_dir"
qt_source="$output_dir/qtbase-everywhere-src-6.12.1"
patch -f -p1 -d "$qt_source" < "$project_dir/third_party/patches/qtbase-6.12.1-CVE-2026-124650-source.diff"

mkdir "$output_dir/build"
cd "$output_dir/build"
cmake_options=(-DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=26.0)
if ! xcodebuild -version >/dev/null 2>&1; then
  cmake_options+=(-DQT_NO_XCODE_MIN_VERSION_CHECK=ON)
fi
"$qt_source/configure" -opensource -confirm-license -release -shared \
  -nomake examples -nomake tests -dbus-runtime -prefix "$output_dir/install" -- \
  "${cmake_options[@]}"
cmake --build . --parallel "${TCP_QT_BUILD_JOBS:-8}" \
  --target Core DBus Gui Widgets QCocoaIntegrationPlugin QOffscreenIntegrationPlugin
printf 'Set TCP_QT_BUILD_DIR to %s/build when building the app.\n' "$output_dir"
