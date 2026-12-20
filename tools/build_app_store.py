#!/usr/bin/env python3
"""Assemble the macOS App Store edition independently of the Homebrew bundle."""

import argparse
from datetime import datetime, timezone
import hashlib
from importlib.metadata import distribution
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib


PROJECT = Path(__file__).resolve().parent.parent
DESKTOP = PROJECT / 'desktop'
BUNDLE_ID = 'com.akfave99.tcp.desktop'
TEAM_ID = os.environ.get('TCP_APPLE_TEAM_ID')
MACOS_MINIMUM = '26.0'
MACH_O = {
    b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe',
    b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca',
}
SANDBOX = 'com.apple.security.app-sandbox'
FILE_ACCESS = 'com.apple.security.files.user-selected.read-only'
HELPER_ENTITLEMENTS = {SANDBOX: True, 'com.apple.security.inherit': True}


def run(*command, cwd=None, output=False):
    result = subprocess.run(command, cwd=cwd, check=True, capture_output=output)
    return result.stdout


def parse_options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build-number', default='1', help='Positive App Store build number')
    parser.add_argument('--local-test', action='store_true', help='Produce an ad hoc signed preview app')
    parser.add_argument('--application-identity', help='SHA-1 fingerprint of the app signing identity')
    parser.add_argument('--installer-identity', help='Name or fingerprint of the Installer identity')
    parser.add_argument('--profile', type=Path, help='Mac App Store provisioning profile')
    parser.add_argument('--keychain', type=Path, help='Search this keychain for the two signing identities')
    options = parser.parse_args()
    if not re.fullmatch(r'[1-9][0-9]{0,3}', options.build_number):
        parser.error('Use a positive build number of at most four digits.')
    signing = (options.application_identity, options.installer_identity, options.profile)
    if options.local_test and any(signing):
        parser.error('Use either local testing or App Store signing.')
    if not options.local_test and not all(signing):
        parser.error('App Store signing requires both identities and the provisioning profile.')
    return options


def profile_entitlements(options):
    if options.local_test:
        return {SANDBOX: True, FILE_ACCESS: True}

    profile = plistlib.loads(run('/usr/bin/security', 'cms', '-D', '-i', str(options.profile), output=True))
    claims = profile['Entitlements']
    if not TEAM_ID:
        raise ValueError('Set TCP_APPLE_TEAM_ID for signing.')
    app_id = f'{TEAM_ID}.{BUNDLE_ID}'
    if profile['TeamIdentifier'] != [TEAM_ID] or claims.get('com.apple.application-identifier') != app_id:
        raise ValueError('The provisioning profile must match TCP’s explicit bundle ID and signing team.')
    if claims.get('get-task-allow') or profile.get('ProvisionedDevices') or profile.get('ProvisionsAllDevices'):
        raise ValueError('Choose a Mac App Store distribution profile.')
    expires = profile['ExpirationDate']
    if expires.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc):
        raise ValueError('The App Store provisioning profile is expired.')
    profile_signers = {hashlib.sha1(certificate).hexdigest().upper()
                       for certificate in profile['DeveloperCertificates']}
    if options.application_identity.upper() not in profile_signers:
        raise ValueError('The application signing identity is not authorized by this profile.')
    return {
        SANDBOX: True, FILE_ACCESS: True,
        'com.apple.application-identifier': app_id,
        'com.apple.developer.team-identifier': TEAM_ID,
    }


def prepare_sources(stage, version, bundle_id, build_number):
    for filename in ('TCP.py', 'NetworkWatch.swift'):
        shutil.copyfile(DESKTOP / 'app_store' / filename, stage / filename)
    for filename in ('meeting_records.py', 'webrtc_stats.py'):
        shutil.copyfile(DESKTOP / filename, stage / filename)
    shutil.copyfile(PROJECT / 'assets/public/TCP.icns', stage / 'TCP.icns')

    licenses = stage / 'Licenses'
    licenses.mkdir()
    notices = PROJECT / 'third_party/licenses'
    for src, name in (
        (PROJECT / 'LICENSE', 'TCP.txt'),
        (notices / 'native/python-3.12.15-LICENSE.txt', 'Python.txt'),
        (notices / 'native/openssl-3.5.9-LICENSE.txt', 'OpenSSL.txt'),
        (notices / 'native/xz-5.8.4-COPYING.0BSD.txt', 'XZ-liblzma.txt'),
        (notices / 'native/mpdecimal-4.0.1-COPYRIGHT.txt', 'mpdecimal.txt'),
        (notices / 'upstream-source/pyobjc_core-13.1.tar.gz/License.txt', 'PyObjC-core.txt'),
        (notices / 'upstream-source/pyobjc_framework_cocoa-13.1.tar.gz/LICENSE.txt', 'PyObjC-Cocoa.txt'),
    ):
        shutil.copyfile(src, licenses / name)
    py2app = distribution('py2app')
    py2app_license = next(path for path in py2app.files or ()
                          if path.name == 'LICENSE.txt' and '.dist-info/' in path.as_posix())
    shutil.copyfile(py2app.locate_file(py2app_license), licenses / 'py2app.txt')

    plist = {
        'CFBundleIdentifier': bundle_id,
        'CFBundleName': 'TCP',
        'CFBundleDisplayName': 'TCP',
        'CFBundleShortVersionString': version,
        'CFBundleVersion': build_number,
        'LSMinimumSystemVersion': MACOS_MINIMUM,
        'LSApplicationCategoryType': 'public.app-category.utilities',
        'NSHumanReadableCopyright': 'Copyright © 2026 akfave99',
    }
    setup_source = f"""from setuptools import setup

setup(
    name='TCP',
    version={version!r},
    app=['TCP.py'],
    data_files=['Licenses'],
    options={{'py2app': {{
        'arch': 'arm64',
        'iconfile': 'TCP.icns',
        'includes': ['zoneinfo', '_zoneinfo'],
        'no_strip': True,
        'plist': {plist!r},
    }}}},
)
"""
    (stage / 'setup.py').write_text(setup_source)


def sign_app(app, stage, main_entitlements, identity, keychain):
    main = app / 'Contents/MacOS/TCP'
    helper = app / 'Contents/MacOS/TCPNetworkWatch'
    for name, entitlements in (('app', main_entitlements), ('helper', HELPER_ENTITLEMENTS)):
        (stage / f'{name}.entitlements').write_bytes(plistlib.dumps(entitlements))

    command = ['/usr/bin/codesign', '--force', '--sign', identity]
    if keychain:
        command.extend(['--keychain', str(keychain)])
    command.extend(['--timestamp=none'] if identity == '-' else ['--timestamp', '--options', 'runtime'])

    code = []
    for path in (app / 'Contents').rglob('*'):
        if path.is_symlink() or not path.is_file() or path == main:
            continue
        with path.open('rb') as stream:
            if stream.read(4) in MACH_O:
                code.append(path)
    for path in code:
        kind = run('/usr/bin/file', '-b', str(path), output=True).decode()
        flags = ['--entitlements', str(stage / 'helper.entitlements')] if 'executable' in kind else []
        run(*command, *flags, str(path))

    frameworks = sorted(
        (path for path in (app / 'Contents/Frameworks').rglob('*.framework') if not path.is_symlink()),
        key=lambda path: len(path.parts), reverse=True,
    )
    for framework in frameworks:
        run(*command, str(framework))
    run(*command, '--entitlements', str(stage / 'app.entitlements'), str(app))
    for path, key in ((app, FILE_ACCESS), (helper, 'com.apple.security.inherit')):
        signed = plistlib.loads(run(
            '/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', str(path), output=True
        ))
        if signed.get(key) is not True or signed.get(SANDBOX) is not True:
            raise RuntimeError(f'{path.name} is missing its App Sandbox entitlement.')


def make_bundle_readable(app):
    # A private build umask can also affect resources created by codesign.
    # Normalize only files that will be installed, leaving staging permissions alone.
    for path in (app, *app.rglob('*')):
        if path.is_symlink():
            path.lchmod(0o755)
            continue
        mode = path.stat().st_mode
        path.chmod(0o755 if stat.S_ISDIR(mode) or mode & 0o111 else 0o644)


def main():
    options = parse_options()
    # productbuild also generates metadata using the current process umask.
    # TemporaryDirectory keeps the build workspace private independently of it.
    os.umask(0o022)
    version = tomllib.loads((PROJECT / 'pyproject.toml').read_text())['project']['version']
    bundle_id = BUNDLE_ID + '.preview' if options.local_test else BUNDLE_ID
    entitlements = profile_entitlements(options)
    output = options.output.resolve()
    artifact = output / ('TCP.app' if options.local_test else f'TCP-{version}-{options.build_number}.pkg')
    if artifact.exists():
        raise FileExistsError(artifact)
    output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix='tcp-app-store-') as directory:
        stage = Path(directory)
        prepare_sources(stage, version, bundle_id, options.build_number)
        run(sys.executable, 'setup.py', 'py2app', cwd=stage)
        app = stage / 'dist/TCP.app'
        helper = app / 'Contents/MacOS/TCPNetworkWatch'
        run('/usr/bin/xcrun', 'swiftc', '-target', f'arm64-apple-macosx{MACOS_MINIMUM}',
            '-module-cache-path', str(stage / 'swift-module-cache'),
            '-O', str(stage / 'NetworkWatch.swift'), '-o', str(helper))
        if options.profile:
            # Embed the verified profile bytes without the browser's download metadata.
            (app / 'Contents/embedded.provisionprofile').write_bytes(options.profile.read_bytes())
        sign_app(app, stage, entitlements, options.application_identity or '-', options.keychain)
        make_bundle_readable(app)
        run('/usr/bin/codesign', '--verify', '--deep', '--strict', str(app))

        if options.local_test:
            run('/usr/bin/ditto', str(app), str(artifact))
            run('/usr/bin/codesign', '--verify', '--deep', '--strict', str(artifact))
        else:
            attributes = run('/usr/bin/xattr', '-rs', str(app), output=True).decode().splitlines()
            quarantined = [entry for entry in attributes if entry.endswith(': com.apple.quarantine')]
            if quarantined:
                raise ValueError(f'App Store packages cannot contain quarantined files: {quarantined}')
            package = stage / artifact.name
            product = ['/usr/bin/productbuild', '--component', str(app), '/Applications',
                       '--sign', options.installer_identity]
            if options.keychain:
                product.extend(['--keychain', str(options.keychain)])
            run(*product, str(package))
            run('/usr/sbin/pkgutil', '--check-signature', str(package))
            shutil.copyfile(package, artifact)
    print(artifact)


if __name__ == '__main__':
    main()
