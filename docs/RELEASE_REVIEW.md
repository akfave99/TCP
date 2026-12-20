# TCP release review

## 0.1.5 security candidate

The source updates AnyIO and certifi beyond the affected versions identified
by GitHub. The source suite passed (221 passed, two skipped), including
coverage for reopening the existing window. A Developer ID
signed candidate passed signature and CLI integrity verification, an offscreen
synthetic GUI check, and certificate-store checks. The two bundled CA files
match and the affected emSign ECC Root CA - G3 is absent. The signed bundle's
Python package versions match `third_party/component-inventory-0.1.5.json`,
and its included license-file checksums were verified. A temporary local-file
Homebrew cask installed the signed 0.1.5 candidate to an isolated folder; its
CLI integrity check and uninstall succeeded. The remaining licensing items and
public Homebrew download have not yet been verified.

## Earlier 0.1.4 candidate

This is a local release candidate, not a public release or legal certification.
The signed app targets Apple Silicon and macOS 26 or later. The Qt libraries
require macOS 14.4, but the bundled Homebrew Python and other binaries have a
macOS 26.0 minimum; the cask uses the higher limit.

**Security update:** GitHub Dependabot identified vulnerable AnyIO and certifi
versions in this 0.1.4 candidate. The 0.1.5 source updates those dependencies;
rebuild and re-audit the app before distributing it. The 0.1.4 app's normal
model client is restricted to a loopback endpoint, which limits the relevant
network exposure, but does not make outdated dependencies suitable for release.

## Verification performed

- The source test suite passed 219 tests, with two opt-in tests skipped. The
  separate smoke test was run with synthetic input and an isolated data
  directory; it reads the local process table.
- The 0.1.4 candidate was signed and verified with the configured Developer ID.
  An isolated GUI check exercised the new icon, software/privacy notice, absence
  of the removed vendor control, and a synthetic three-source report.
- A temporary Homebrew cask installed the 0.1.4 archive to a separate folder,
  and its CLI integrity verification succeeded after approving that unnotarized
  test copy. Homebrew uninstalled the test app and command successfully.
- The updated `tools/build_release.sh` completed in an isolated source copy
  using an ad hoc signature for local testing. Its extracted app passed
  signature verification, CLI integrity verification with Keychain disabled,
  and an offscreen synthetic GUI check. This checks the build workflow, not
  the exact Developer ID signature or a bit-for-bit reproducible archive.
- A disposable 0.1.3 app copy loaded a replaced arm64-only QtCore library after
  an ad hoc re-sign and passed the synthetic GUI check. This demonstrates that
  replacement route, not that all independently rebuilt Qt variants work.
- Qt source archives and listed dependency source archives were verified by
  checksum. Qt/PySide wheel patch and build-configuration correspondence has
  not been independently reproduced. The included PySide source archive has
  upstream CI build instructions, but those instructions refer to an external
  Qt installation and CI environment variables; they do not by themselves
  establish the precise source and options used for the distributed wheel.
- A limited scan of the local staged source found no captures, databases,
  personal home-directory paths, portrait filenames, or common credential
  patterns. The signed archive was also checked for those paths and key
  markers. Its certificate bundles and CPython's public test certificates are
  expected: all 14 bundled test keys matched the installed Python test
  fixtures byte for byte. These checks do not prove that every private detail
  has been identified; review the exact staged content before publication.

At the time of this review, the planned public Homebrew URL and binary release
did not yet exist. The app is signed but notarization was previously deferred;
ordinary users may need to approve first launch in macOS. Check the current
release and tap before relying on the installation instructions.
