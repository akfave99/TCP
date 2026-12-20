# Qt and PySide review

The original 0.1.5 candidate included Qt 6.12.1 from the PySide6 Essentials
wheel and the matching Shiboken6 wheel. Both architecture slices of its QtGui
library contain the affected FreeType engine. The replacement build compiles
the four Qt frameworks and two platform plugins from the verified Qt Base
6.12.1 release archive with the [production-source fix](../third_party/patches/qtbase-6.12.1-CVE-2026-124650-source.diff)
and retains the original PySide and Shiboken bindings.
[Qt's CVE-2026-124650 advisory](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt)

## What the review verified

- Both macOS universal wheels matched their SHA-256 pins in `uv.lock` and
  the publishers' PyPI files. For the four Qt frameworks, two platform
  plugins, three PySide bindings, two binding support libraries, and the
  Shiboken extension, every file-backed Mach-O section and UUID matched the
  same architecture slice in the official wheel. This check excluded
  relocation load commands and signature records. The embedded Python package
  metadata also matched. [PySide6 Essentials 6.12.1](https://pypi.org/project/PySide6-Essentials/6.12.1/),
  [Shiboken6 6.12.1](https://pypi.org/project/shiboken6/6.12.1/)
- The bundle uses shared libraries. The exact [LGPLv3](../third_party/licenses/qt/LGPL-3.0-only.txt)
  and [GPLv3](../third_party/licenses/qt/GPL-3.0-only.txt) texts from the official
  source packages are available together in the updated source tree. Preserve
  them, the upstream attributions, the source archives, and the
  [library replacement instructions](../third_party/REPLACING_QT.md) in the
  next binary. [Qt's LGPL distribution guidance](https://www.qt.io/development/open-source-lgpl-obligations)
- The bundled Qt Base and Qt for Python source archives match the upstream
  6.12.1 versions and published checksums. The upstream PySide CI recipe
  references an external Qt install and CI-supplied options. The PyPI wheels
  lack source build attestations, so the available files establish
  wheel-to-bundle correspondence and version-matched upstream source. Exact
  source-to-wheel correspondence and the original build configuration remain
  unverified. [Qt for Python source releases](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/),
  [Qt for Python build guide](https://doc.qt.io/qtforpython-6/building_from_source/macOS.html)

For a source-built release, keep the exact source archives, patches, and build
options for the libraries that actually ship. Verify that the release's
binary notices reflect any changed components and that users can still run a
copy with a replacement LGPL library.

The replacement build targets Apple Silicon with macOS 26 or later.
[The build recipe](../tools/build_patched_qt.sh) records the configuration and
the SHA-256 of the upstream source archive. The pinned source patch excludes
upstream regression-test changes. The bundled command passed integrity
verification and all six offscreen GUI tests passed against the patched Qt
runtime. Notarized first launch and installed upgrade still need verification.
