# Third-party notices for TCP 0.1.7

The 0.1.7 build uses the dependency versions listed in the 0.1.5 inventory,
with the documented Qt Base backport. Verify the final signed bundle before
distributing the app.

TCP's original code uses the [MIT License](LICENSE). The application
also contains independently licensed software. The exact copyright and
license texts collected for this build are in [third_party/licenses](third_party/licenses/);
in the app, select **Licenses and notices**. The accompanying
[component inventory](third_party/component-inventory-0.1.5.json) records
package metadata observed in the pruned release candidate. A package's own
metadata is evidence, not a substitute for the license and copyright text.

## Qt and Qt for Python

This build uses Qt Core, Qt GUI, Qt Widgets and Qt D-Bus 6.12.1, together with
the Cocoa and offscreen platform plugins, PySide6 Essentials 6.12.1 and
Shiboken6 6.12.1. Qt and Qt for Python are copyright The Qt Company Ltd. and
other contributors. TCP uses their open-source LGPL version 3 terms.
Read the [LGPLv3 text](third_party/licenses/qt/LGPL-3.0-only.txt) together with
the [GPLv3 text](third_party/licenses/qt/GPL-3.0-only.txt). The upstream
third-party attributions and license notices are in
`third_party/licenses/upstream-source/` inside the notices folder.

TCP does not require the Qt Quick 3D, Graphs, HTTP Server, Lottie, Quick
Timeline, QML Compiler or WebEngine frameworks; the release build removes them
and other unused Qt frameworks and tools. The presence of a license text in
the upstream source notices does not mean every component in that source is
included in the app. See [Qt's licensing overview](https://doc.qt.io/qt-6/licensing.html)
and [Qt's third-party code index](https://doc.qt.io/qt-6/licenses-used-in-qt.html).

Version-matched Qt base and Qt for Python source archives are included in the
app's `ThirdPartyLicenses/sources/` directory. They are upstream release
archives, verified against the publisher's SHA-256. The app uses Qt as shared
libraries. You may modify and replace the LGPL components under the applicable
license terms. See [third_party/REPLACING_QT.md](third_party/REPLACING_QT.md)
for build and installation information and its stated verification limits.

The Developer ID release build compiles the Qt frameworks and platform
plugins from Qt Base 6.12.1 with Qt's
[CVE-2026-124650 production-source fix](third_party/patches/qtbase-6.12.1-CVE-2026-124650-source.diff).
The included build recipe is `ThirdPartyLicenses/tools/build_patched_qt.sh`.
The PySide and Shiboken bindings remain from the official 6.12.1 wheels.

## SQLCipher and encryption libraries

The Python binding `sqlcipher3` 0.6.5 contains SQLCipher 4.20.0 Community
Edition, SQLite 3.54.1 and OpenSSL 3.6.0, linked into the extension. The
binding's Zlib-style license and the SQLCipher copyright and BSD-style license
from the shipped source are included in the licenses folder. SQLCipher is
copyright ZETETIC LLC; this product includes software developed by the SQLite
Project and software developed by the OpenSSL Project. SQLite's public-domain
notice and the OpenSSL Apache-2.0 license are included. See
[SQLCipher's license information](https://www.zetetic.net/sqlcipher/license/).

The Python runtime separately includes the dynamically linked OpenSSL 3.5.9,
SQLite 3.54.0, liblzma from XZ Utils 5.8.4, and libmpdec 4.0.1. Their notices
are in `third_party/licenses/native/`. The bundled CPython 3.12.15 license is there too.

## Python packages

The bundle includes Click, HTTPX, HTTPCore, AnyIO, certifi, idna, h11,
openpyxl, et_xmlfile, psutil, PyObjC, rumps, typing_extensions, setuptools and
its vendored dependencies, among others. The inventory identifies the package
versions and license expressions supplied in their metadata. Original package
copyright and license texts are included under `third_party/licenses/python-metadata/`
and `third_party/licenses/upstream-source/`. This includes setuptools' vendored
`autocommand` 2.2.2, whose metadata identifies LGPLv3; its source is included
in the accompanying setuptools source archive.

The bundled certifi CA certificates are distributed under MPL 2.0. The full
license is in `third_party/licenses/native/Mozilla-Public-License-2.0.txt`, and
the matching certifi source archive is included with the app's notices.

The copies of vendor source and metadata are provided to preserve notices;
their original licenses govern them. Inclusion does not imply that all software
in each upstream source archive is part of TCP.
