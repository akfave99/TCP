#!/bin/bash
set -euo pipefail
PROJECT_DIR=$(cd "$(dirname "$0")/.." && pwd)
if [ "$(git -C "$PROJECT_DIR" rev-parse --show-toplevel)" != "$PROJECT_DIR" ]; then
  echo 'Build from a Git checkout rooted at the TCP project.' >&2
  exit 1
fi
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/tcp-release.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT
IDENTITY="${TCP_SIGN_IDENTITY:--}"
TEAM_ID="${TCP_SIGN_TEAM_ID:-}"
if [ "$IDENTITY" != '-' ] && [ -z "$TEAM_ID" ]; then
  echo 'TCP_SIGN_TEAM_ID is required for Developer ID release builds.' >&2
  exit 1
fi
QT_BUILD_DIR="${TCP_QT_BUILD_DIR:-}"
if [ "$IDENTITY" != '-' ] && [ -z "$QT_BUILD_DIR" ]; then
  echo 'Build the patched QtBase runtime with tools/build_patched_qt.sh before signing a release.' >&2
  exit 1
fi
if [ -n "$QT_BUILD_DIR" ]; then
  QT_BUILD_DIR=$(cd "$QT_BUILD_DIR" && pwd -P)
fi
export TCP_SIGN_IDENTITY="$IDENTITY"
export TCP_SIGN_TEAM_ID="$TEAM_ID"
# Stage only version-controlled build inputs. In particular, never package
# untracked captures, logs, local metadata, or archived builds by directory.
git -C "$PROJECT_DIR" ls-files -z -- assets/public desktop docs/QT_REVIEW.md scripts tcp \
  third_party tools LICENSE THIRD_PARTY_NOTICES.md pyproject.toml uv.lock |
  rsync -a --from0 --files-from=- "$PROJECT_DIR/" "$BUILD_DIR/"
(cd "$BUILD_DIR" && uv run --no-project --python 3.12 python tools/download_release_sources.py)
(cd "$BUILD_DIR" && uv sync --locked --group desktop --group dev --no-editable --python 3.12)
PYTHON_BIN="$BUILD_DIR/.venv/bin/python"
"$PYTHON_BIN" -c 'import sys; assert sys.version_info[:3] == (3, 12, 15), "Review native-library notices before changing the Python runtime"'
for package_version in 'openssl@3 3.5.9' 'xz 5.8.4' 'mpdecimal 4.0.1' 'sqlite 3.54.0'; do
  package=${package_version% *}
  if [ "$(brew list --versions "$package")" != "$package_version" ]; then
    echo "Review native-library notices and update the expected version: $package_version" >&2
    exit 1
  fi
done
PYTHONDONTWRITEBYTECODE=1 TCP_KEYCHAIN_DISABLE=1 PYTHONPATH="$BUILD_DIR" "$PYTHON_BIN" -c 'from tcp._integrity import verify_integrity; r=verify_integrity(); print(r.describe()); raise SystemExit(not r.ok)'
(cd "$BUILD_DIR/desktop" && "$PYTHON_BIN" setup.py py2app)
APP="$BUILD_DIR/desktop/dist/TCP.app"
cp "$BUILD_DIR/desktop/tcp" "$APP/Contents/Resources/tcp-cli"
chmod +x "$APP/Contents/Resources/tcp-cli"
"$PYTHON_BIN" "$BUILD_DIR/tools/embed_runtime_dependencies.py" "$APP"
"$PYTHON_BIN" "$BUILD_DIR/tools/prune_qt_bundle.py" "$APP"
if [ -n "$QT_BUILD_DIR" ]; then
  "$PYTHON_BIN" "$BUILD_DIR/tools/stage_patched_qt.py" "$QT_BUILD_DIR" "$APP"
  mkdir -p "$APP/Contents/Resources/ThirdPartyLicenses/tools"
  cp "$BUILD_DIR/tools/build_patched_qt.sh" "$BUILD_DIR/tools/stage_patched_qt.py" \
    "$APP/Contents/Resources/ThirdPartyLicenses/tools/"
fi
mkdir -p "$APP/Contents/Resources/ThirdPartyLicenses/sources"
cp "$BUILD_DIR"/release/source/*.tar.* "$BUILD_DIR/release/source/SHA256SUMS" "$APP/Contents/Resources/ThirdPartyLicenses/sources/"
if ! file "$APP/Contents/MacOS/TCP" | grep -q 'Mach-O'; then
  echo 'The GUI executable was overwritten or is not a Mach-O binary.' >&2
  exit 1
fi
# py2app can leave trailing bytes on the copied xz library; use the verified
# local Homebrew library if its bundled copy fails signature verification.
LIB="$APP/Contents/Frameworks/liblzma.5.dylib"
if [ -f "$LIB" ] && ! codesign --verify "$LIB" >/dev/null 2>&1; then
  cp "$(brew --prefix xz)/lib/liblzma.5.dylib" "$LIB"
fi
"$PYTHON_BIN" "$BUILD_DIR/tools/sign_resources.py" "$APP"
if [ "$IDENTITY" = '-' ]; then
  echo 'Creating an ad hoc signed build for local testing only.'
  codesign --force --deep --sign - "$APP"
else
  codesign --force --deep --options runtime --timestamp --sign "$IDENTITY" "$APP"
fi
codesign --verify --deep --strict "$APP"
mkdir -p "$PROJECT_DIR/release"
VERSION=$(cd "$PROJECT_DIR" && "$PYTHON_BIN" -c 'import pathlib,tomllib; print(tomllib.loads(pathlib.Path("pyproject.toml").read_text())["project"]["version"])')
ARCHIVE="$PROJECT_DIR/release/TCP-$VERSION.zip"
if [ -e "$ARCHIVE" ]; then
  echo "Refusing to overwrite existing archive: $ARCHIVE" >&2
  exit 1
fi
(cd "$BUILD_DIR/desktop/dist" && /usr/bin/zip -qry -X "$ARCHIVE" TCP.app)
printf 'Created %s. Update and retest the cask checksum before using it.\n' "$ARCHIVE"
