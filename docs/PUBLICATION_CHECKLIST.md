# TCP publication checklist

**Status: source preview.** This checklist records outstanding work for a
distributable binary and Homebrew release. It is a practical record, not a
legal opinion or certification of the project.

## Rights and repository contents

- [x] The maintainer selected MIT for TCP's original code; the project
  includes [LICENSE](../LICENSE) and corresponding package metadata.
- [x] Replace artwork without documented redistribution rights with generated
  artwork and retain a record of its origin in [ARTWORK_RIGHTS.md](ARTWORK_RIGHTS.md).
- [ ] Confirm that all contributed code, documentation, tests, and included
  assets can be distributed under their stated terms. Audit any copied or
  generated material and preserve required notices. The MIT license for
  TCP does not grant rights in other parties' software or trademarks.
- [ ] Review source, tests, examples, and history for personal paths, real
  process or network data, secrets, and unapproved assets. Ignore rules do not
  remove tracked files, prior commits, or files added by force.
- [ ] Inspect the exact staged files and all history before any push. Keep
  machine-specific build artifacts and release archives outside version control.
- [ ] Review the project name for conflicting marks in relevant markets. The
  [USPTO trademark search](https://www.uspto.gov/trademarks/search) is a
  starting point, not proof that the name is available worldwide.
- [ ] Because the software uses encryption, review the legal treatment of the
  actual source and the exact binary in relevant jurisdictions before release.
  For the United States, the current text of
  [15 CFR 742.15(b)](https://www.bis.gov/regulations/ear/742) and
  [15 CFR 740.17](https://www.bis.gov/regulations/ear/740) distinguish cases;
  applicability, classification, and any notification depend on the facts.
  Do not assume that publishing source automatically settles the app's status.

## Project operations

- [x] Enable GitHub private vulnerability reporting for the public repository
  and verify the setting. A test report has not been submitted.
- [ ] Establish a backup confidential security contact and a confidential
  contact for other conduct concerns; update [SECURITY.md](../SECURITY.md) and
  the [code of conduct](../CODE_OF_CONDUCT.md) when those channels exist.
- [x] Run the local tests and an isolated smoke test; results are recorded in
  [RELEASE_REVIEW.md](RELEASE_REVIEW.md). The smoke test uses a temporary data
  directory and reads the current process table.
- [ ] Set up CI if desired; it is not currently configured.
- [ ] Review the README and privacy description against the release. The
  historical detection changelog's approximate monthly impact is not supported
  by a measurement in the repository; retain it as an unverified historical
  claim or correct the README and spreadsheet changelog together.
- [ ] Have qualified counsel review rights, privacy, trademark, and encryption
  distribution questions as appropriate. Do not invent signatures, permissions,
  a privacy contact, a legal entity, or a support commitment.

## App bundle and Homebrew release

- [x] Build in an isolated environment from the dependency lockfile, remove
  unused Qt frameworks and tools, and record the package metadata and native
  library versions in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
  Include the collected license and copyright texts and version-matched source
  archives in the app. A disposable re-signed app successfully loaded a
  replacement QtCore library.
- [ ] Independently verify that the Qt/PySide wheel build used no patches absent
  from the supplied upstream 6.12.1 source archives, and obtain appropriate
  license review of the exact distribution. A top-level MIT license does not
  determine a bundled dependency's terms. Qt describes its module licensing in
  [Qt licensing](https://doc.qt.io/qt-6/licensing.html).
- [ ] Check that the final app and archive contain the new public artwork and
  no portrait, private data, local absolute paths, keys, or stale copies.
  Test live traffic, saved captures, notifications, encryption, integrity,
  launch, update, and uninstall using disposable data.
- [ ] Produce an independently verifiable signed release and record checksums.
  Notarization was previously deferred; decide how to handle it before broad
  distribution. A signed but unnotarized app can still encounter Gatekeeper.
  See [Apple's distribution guidance](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).
- [x] Prepare a portable cask pointing to the project's GitHub release URL. A
  local-file test cask installed and ran the signed candidate;
  the test app and command were removed afterward.
- [ ] Publish an approved archive and tap, then test the public HTTPS download,
  its checksum, first launch, command-line use, upgrade, and uninstall on a
  separate clean supported Mac. The planned URL cannot work before publication.
- [ ] Review the remaining items and the exact release contents and visibility
  against the owner's authorization before distributing a binary or tap.
