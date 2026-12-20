# Replacing Qt in TCP

TCP uses dynamically linked Qt and PySide6 under LGPL version 3. You
have the rights described in the included license text, including the ability
to modify the LGPL-covered libraries. The app's `ThirdPartyLicenses/sources/`
directory contains the version-matched Qt base and PySide6/Shiboken6 source
archives, plus checksums. Qt's [build documentation](https://doc.qt.io/qt-6/build-sources.html)
and [Qt for Python build documentation](https://doc.qt.io/qtforpython-6/building_from_source/index.html)
describe their build systems.

The TCP source contains `desktop/setup.py` and the tools used to
assemble the application. The app's Qt frameworks are in
`Contents/Resources/lib/python3.12/PySide6/Qt/lib/`; the Python bindings are
in `Contents/Resources/lib/python3.12/PySide6/`. Preserve architecture,
install names, and compatibility when replacing components. Work on a copy of
the app and retain the original and your data backups.

To build the release's Qt runtime, run `build_patched_qt.sh` from the notices
folder's `tools/` directory with the included Qt Base source archive and a
new output directory. The script applies the included Qt security patch.
The project tool `tools/stage_patched_qt.py` installs the resulting frameworks
and plugins in a copy of the app using its existing library paths. Re-sign the
copy after making any replacement.

macOS signatures cover the app and its libraries. After replacing a component,
re-sign your local copy. The following uses an ad hoc signature rather than the
publisher's Developer ID. In Terminal, set `APP` to the full path of your copy:

```sh
APP="/path/to/your/TCP.app"
TCP_SIGN_IDENTITY=- /usr/bin/python3 \
  "$APP/Contents/Resources/ThirdPartyLicenses/tools/sign_resources.py" "$APP"
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
```

The resulting app no longer has the original publisher's signature. macOS may
require you to approve opening your own modified copy. Do not turn off
system-wide security settings. Retain the original license notices when
redistributing covered components.

For the preceding 0.1.3 candidate, a disposable copy's QtCore framework was replaced by an
arm64-only copy, all embedded binaries and the app were ad hoc signed, and
the packaged GUI and a synthetic three-source evidence report ran. This tests
the replacement and signing route; it does not establish that an independently
rebuilt Qt library will work without compatible build flags and install names.
Compare any replacement build with the bundled modules and run the desktop
tests before relying on it. See the [Qt and PySide review](../docs/QT_REVIEW.md)
for the relationship between the wheels, the source archives, and the shipped
binaries.
