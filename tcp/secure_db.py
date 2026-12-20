"""SQLCipher access and non-destructive conversion of TCP databases.

A key is created only by the explicit encryption command. Existing databases
are never overwritten by conversion. Secrets are not passed via process args.
"""
from __future__ import annotations

import os
import hashlib
import struct
from contextlib import closing
import re
import secrets
import sqlite3
import tempfile
from pathlib import Path

SERVICE = "tcp.database"
ACCOUNT = "sqlcipher-key-v1"
SQLITE_HEADER = b"SQLite format 3\x00"


def _keychain_query():
    import Security as sec
    return {sec.kSecClass: sec.kSecClassGenericPassword,
            sec.kSecAttrService: SERVICE, sec.kSecAttrAccount: ACCOUNT}


def _read_key() -> str | None:
    import Security as sec
    query = _keychain_query()
    query[sec.kSecReturnData] = True
    query[sec.kSecMatchLimit] = sec.kSecMatchLimitOne
    status, data = sec.SecItemCopyMatching(query, None)
    if status == sec.errSecItemNotFound:
        return None
    if status != sec.errSecSuccess:
        raise RuntimeError(f"macOS Keychain could not read database key (status {status})")
    return bytes(data).decode("ascii")


def get_key() -> str:
    value = _read_key()
    if not value or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise RuntimeError("TCP database key is missing or unavailable in macOS Keychain")
    return value


def create_key() -> str:
    """Create once using atomic SecItemAdd; never replace an existing key."""
    import Security as sec
    current = _read_key()
    if current is None:
        value = secrets.token_hex(32)
        query = _keychain_query()
        query[sec.kSecValueData] = value.encode("ascii")
        status, _ = sec.SecItemAdd(query, None)
        if status not in (sec.errSecSuccess, sec.errSecDuplicateItem):
            raise RuntimeError(f"macOS Keychain could not store database key (status {status})")
        current = _read_key()
    if not current or not re.fullmatch(r"[0-9a-f]{64}", current):
        raise RuntimeError("Could not verify the database key in macOS Keychain")
    return current


def is_plaintext(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(16) == SQLITE_HEADER


def open_database(path: Path, *, readonly: bool = False, key: str | None = None):
    """Open plaintext or SQLCipher data, failing closed if its key is unavailable."""
    path = Path(path)
    if readonly and not path.is_file():
        raise FileNotFoundError(path)
    encrypted = path.exists() and path.stat().st_size > 0 and not is_plaintext(path)
    target = path.resolve().as_uri() + "?mode=ro" if readonly else str(path)
    if not encrypted:
        return sqlite3.connect(target, uri=readonly)
    from sqlcipher3 import dbapi2 as cipher
    actual = key if key is not None else get_key()
    if not re.fullmatch(r"[0-9a-f]{64}", actual):
        raise ValueError("Invalid SQLCipher key")
    conn = cipher.connect(target, uri=readonly)
    try:
        conn.execute(f'''PRAGMA key = "x'{actual}'"''')
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except Exception:
        conn.close()
        raise
    return conn


def row_factory(conn):
    """Return the row type corresponding to the actual DB-API driver."""
    if isinstance(conn, sqlite3.Connection):
        return sqlite3.Row
    from sqlcipher3 import dbapi2 as cipher
    return cipher.Row


def _table_digest(conn, name: str) -> tuple[int, str]:
    """Order-independent SHA-256 over typed row hashes, including duplicates."""
    quoted = '"' + name.replace('"', '""') + '"'
    hashes = []
    for row in conn.execute("SELECT * FROM " + quoted):
        h = hashlib.sha256()
        for value in row:
            if value is None:
                tag, raw = b"N", b""
            elif isinstance(value, int):
                tag, raw = b"I", str(value).encode("ascii")
            elif isinstance(value, float):
                tag, raw = b"F", struct.pack(">d", value)
            elif isinstance(value, str):
                tag, raw = b"T", value.encode("utf-8")
            else:
                tag, raw = b"B", bytes(value)
            h.update(tag); h.update(len(raw).to_bytes(8, "big")); h.update(raw)
        hashes.append(h.digest())
    combined = hashlib.sha256()
    for digest in sorted(hashes):
        combined.update(digest)
    return len(hashes), combined.hexdigest()


def encrypt_copy(source: Path, destination: Path, key: str) -> None:
    """Export a consistent plaintext read snapshot into a new encrypted file.

    Verifies integrity, table names and per-table content hashes, then publishes with an
    exclusive hard link. Never overwrites destination or alters source.
    """
    from sqlcipher3 import dbapi2 as cipher
    source, destination = Path(source), Path(destination)
    if not source.is_file() or not is_plaintext(source):
        raise ValueError("Source must be an existing plaintext SQLite database")
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("Invalid SQLCipher key")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(destination)
    fd, temp_name = tempfile.mkstemp(prefix=".tcp-cipher-", dir=destination.parent)
    os.close(fd)
    temporary = Path(temp_name)
    src = None
    try:
        uri = source.resolve().as_uri() + "?mode=ro"
        src = cipher.connect(uri, uri=True)
        src.execute("BEGIN")
        version = src.execute("PRAGMA user_version").fetchone()[0]
        appid = src.execute("PRAGMA application_id").fetchone()[0]
        schema_sql = "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        schema = src.execute(schema_sql).fetchall()
        tables = [r[1] for r in schema if r[0] == "table"]
        if src.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'").fetchone():
            tables.append("sqlite_sequence")
        digests = {name: _table_digest(src, name) for name in tables}
        src.execute("ATTACH DATABASE ? AS encrypted KEY ?", (str(temporary), "x'" + key + "'"))
        src.execute("SELECT sqlcipher_export('encrypted')").fetchone()
        src.execute(f"PRAGMA encrypted.user_version = {int(version)}")
        src.execute(f"PRAGMA encrypted.application_id = {int(appid)}")
        src.commit()
        src.execute("DETACH DATABASE encrypted")
        src.close(); src = None
        with closing(open_database(temporary, readonly=True, key=key)) as check:
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Encrypted database integrity check failed")
            if check.execute(schema_sql).fetchall() != schema:
                raise RuntimeError("Encrypted database schema does not match source")
            for name, digest in digests.items():
                if _table_digest(check, name) != digest:
                    raise RuntimeError("Encrypted database rows do not match source")
            if check.execute("PRAGMA user_version").fetchone()[0] != version:
                raise RuntimeError("Encrypted database user_version does not match source")
            if check.execute("PRAGMA application_id").fetchone()[0] != appid:
                raise RuntimeError("Encrypted database application_id does not match source")
        if is_plaintext(temporary):
            raise RuntimeError("Encrypted output has a plaintext SQLite header")
        os.chmod(temporary, 0o600)
        os.link(temporary, destination)  # fails rather than replacing existing data
    finally:
        if src is not None:
            src.close()
        temporary.unlink(missing_ok=True)

ACTIVE_MARKER = "encrypted-active"
ENCRYPTED_NAME = "tcp-encrypted.db"


def resolve_db_path(root: Path) -> Path:
    """Use encrypted storage only after a successful explicit activation.

    A broken marker fails closed; never silently return to plaintext.
    """
    dbdir = Path(root) / "db"
    marker = dbdir / ACTIVE_MARKER
    if not marker.exists():
        return dbdir / "tcp.db"
    if marker.is_symlink() or marker.read_text(encoding="ascii").strip() != ENCRYPTED_NAME:
        raise RuntimeError("Invalid encryption activation marker; refusing plaintext fallback")
    encrypted = dbdir / ENCRYPTED_NAME
    if not encrypted.is_file() or encrypted.stat().st_size == 0 or is_plaintext(encrypted):
        raise RuntimeError("Active encrypted database is missing or invalid; refusing plaintext fallback")
    return encrypted


def _require_quiescent_database(source: Path) -> None:
    """Fail closed unless both known launchd agents are unloaded and no process has the DB open."""
    import subprocess
    uid = os.getuid()
    for label in ("com.spyshoot.sampler", "com.akfave99.tcp.sampler"):
        p = subprocess.run(["/bin/launchctl", "print", f"gui/{uid}/{label}"], capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            raise RuntimeError(f"Stop the launchd sampler {label} before activating encryption")
        if 'Could not find service' not in (p.stdout + p.stderr):
            raise RuntimeError(f"Could not verify sampler state for {label}; activation stopped")
    if not source.is_file():
        raise RuntimeError("Plaintext source database is missing; activation stopped")
    for path in (source, Path(str(source) + "-wal"), Path(str(source) + "-shm")):
        if not path.exists():
            continue
        p = subprocess.run(["/usr/sbin/lsof", "-t", str(path)], capture_output=True, text=True, timeout=15)
        if p.stdout.strip() or p.returncode not in (0, 1):
            raise RuntimeError("A process may have the database open, or lsof could not check; activation stopped")
        if p.stderr.strip():
            raise RuntimeError("lsof reported an error; activation stopped")


def activate_encryption(root: Path, key: str, guard=None) -> Path:
    """Create a verified encrypted active database while preserving plaintext.

    Callers must stop all old TCP writers. The default guard checks the
    known launchd jobs and open database files twice. An exclusive marker makes
    the switch visible to new versions of the CLI, sampler and helpers. Older
    program versions do not honor this marker and must remain stopped.
    """
    root = Path(root)
    source = root / "db" / "tcp.db"
    destination = root / "db" / ENCRYPTED_NAME
    marker = root / "db" / ACTIVE_MARKER
    if marker.exists():
        result = resolve_db_path(root)
        with closing(open_database(result, readonly=True, key=key)) as db:
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return result
    check = guard or _require_quiescent_database
    check(source)
    encrypt_copy(source, destination, key)
    # Refuse to switch if the source changed during export or was reopened.
    check(source)
    import sqlite3 as plain
    with closing(plain.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as original:
        original.execute("BEGIN")
        with closing(open_database(destination, readonly=True, key=key)) as encrypted:
            query = "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
            schema = original.execute(query).fetchall()
            if schema != encrypted.execute(query).fetchall():
                raise RuntimeError("Source schema changed during migration; encryption was not activated")
            names = [r[1] for r in schema if r[0] == "table"]
            if original.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'").fetchone():
                names.append("sqlite_sequence")
            if any(_table_digest(original, n) != _table_digest(encrypted, n) for n in names):
                raise RuntimeError("Source records changed during migration; encryption was not activated")
    check(source)
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(ENCRYPTED_NAME + "\n")
        f.flush(); os.fsync(f.fileno())
    return destination
