import sqlite3
from pathlib import Path

import pytest

from tcp.secure_db import encrypt_copy, is_plaintext, open_database


def test_encrypt_copy_preserves_data_and_source_and_never_overwrites(tmp_path: Path):
    source, dest = tmp_path / "old.db", tmp_path / "new.db"
    with sqlite3.connect(source) as db:
        db.execute("create table facts (id integer primary key, value text)")
        db.execute("insert into facts values (1, 'evidence')")
        db.execute("pragma user_version=7")
    key = "ab" * 32
    encrypt_copy(source, dest, key)
    assert is_plaintext(source) and not is_plaintext(dest)
    with open_database(dest, readonly=True, key=key) as db:
        assert db.execute("select * from facts").fetchall() == [(1, "evidence")]
        assert db.execute("pragma user_version").fetchone()[0] == 7
    with pytest.raises(Exception):
        open_database(dest, readonly=True, key="cd" * 32)
    with pytest.raises(FileExistsError):
        encrypt_copy(source, dest, key)
    with sqlite3.connect(source) as db:
        assert db.execute("select value from facts").fetchone()[0] == "evidence"


def test_encrypted_database_works_in_sampler_and_desktop(tmp_path, monkeypatch):
    import sys
    from tcp import secure_db
    from tcp.storage import ensure_schema
    from tcp.sample._storage import open_db
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "desktop"))
    from data import read_findings
    source, dest = tmp_path / "source.db", tmp_path / "encrypted.db"
    with sqlite3.connect(source) as db:
        ensure_schema(db)
        db.execute("insert into snapshots (source,captured_at,host,row_count,sha256) values ('ps','2026-01-01','mac',0,'hash')")
        db.execute("insert into anomalies (snapshot_id,process_name,pid,rule,severity,message,detected_at) values (1,'example',1,'rule','warn','message','2026-01-01')")
    key = "ac" * 32
    encrypt_copy(source, dest, key)
    monkeypatch.setattr(secure_db, "get_key", lambda: key)
    assert read_findings(dest)[0]["process_name"] == "example"
    conn = open_db(dest)
    try:
        assert conn.execute("select count(*) from anomalies").fetchone()[0] == 1
    finally:
        conn.close()
    with pytest.raises(sqlite3.DatabaseError):
        with sqlite3.connect(dest) as db:
            db.execute("select * from anomalies").fetchall()


def test_key_creation_does_not_replace_a_concurrent_key(monkeypatch):
    import sys
    from types import SimpleNamespace
    from tcp import secure_db
    existing = "ef" * 32
    reads = iter([None, existing])
    monkeypatch.setattr(secure_db, "_read_key", lambda: next(reads))
    fake = SimpleNamespace(**{n: n for n in ("kSecClass", "kSecClassGenericPassword", "kSecAttrService", "kSecAttrAccount", "kSecValueData")}, errSecSuccess=0, errSecDuplicateItem=-25299, SecItemAdd=lambda q, r: (-25299, None))
    monkeypatch.setitem(sys.modules, "Security", fake)
    assert secure_db.create_key() == existing


def test_activation_switches_new_readers_and_preserves_plaintext(tmp_path, monkeypatch):
    from tcp import secure_db
    root = tmp_path / "data"; (root / "db").mkdir(parents=True)
    source = root / "db/tcp.db"
    with sqlite3.connect(source) as c:
        c.execute("create table facts (id integer primary key autoincrement, value text)")
        c.execute("insert into facts(value) values ('kept')")
    key = "fe" * 32
    calls = []
    dest = secure_db.activate_encryption(root, key, guard=lambda p: calls.append(p))
    assert len(calls) == 3
    assert source.exists() and secure_db.is_plaintext(source)
    assert secure_db.resolve_db_path(root) == dest
    monkeypatch.setattr(secure_db, "get_key", lambda: key)
    with secure_db.open_database(dest) as db:
        db.execute("insert into facts(value) values ('encrypted')")
    with sqlite3.connect(source) as db:
        assert db.execute("select count(*) from facts").fetchone()[0] == 1
    assert secure_db.activate_encryption(root, key, guard=lambda p: pytest.fail("idempotent activation should not rerun")) == dest


def test_activation_marker_never_falls_back_to_plaintext(tmp_path):
    from tcp import secure_db
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / secure_db.ACTIVE_MARKER).write_text("missing-or-invalid")
    with pytest.raises(RuntimeError, match="refusing plaintext fallback"):
        secure_db.resolve_db_path(tmp_path)


def test_activation_guard_rejects_running_sampler(tmp_path, monkeypatch):
    import subprocess
    from tcp import secure_db
    source = tmp_path / "source.db"
    source.touch()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, stdout="loaded", stderr=""))
    with pytest.raises(RuntimeError, match="Stop the launchd sampler"):
        secure_db._require_quiescent_database(source)


def test_empty_active_database_is_rejected(tmp_path):
    from tcp import secure_db
    dbdir = tmp_path / "db"; dbdir.mkdir()
    (dbdir / secure_db.ACTIVE_MARKER).write_text(secure_db.ENCRYPTED_NAME)
    (dbdir / secure_db.ENCRYPTED_NAME).touch()
    with pytest.raises(RuntimeError, match="refusing plaintext fallback"):
        secure_db.resolve_db_path(tmp_path)


def test_sampler_uses_activated_encrypted_database(tmp_path, monkeypatch):
    from tcp import secure_db
    from tcp.storage import ensure_schema
    from tcp.sample.psutil_sampler import run_sample
    root = tmp_path / "data"; (root / "db").mkdir(parents=True)
    source = root / "db" / "tcp.db"
    with sqlite3.connect(source) as db:
        ensure_schema(db)
    key = "a2" * 32
    dest = secure_db.activate_encryption(root, key, guard=lambda _: None)
    monkeypatch.setattr(secure_db, "get_key", lambda: key)
    result = run_sample(data_dir=root, proc_iter=lambda: [])
    assert result.db_path == dest
    with sqlite3.connect(source) as db:
        assert db.execute("select count(*) from snapshots").fetchone()[0] == 0
    with secure_db.open_database(dest, readonly=True) as db:
        assert db.execute("select count(*) from snapshots").fetchone()[0] == 1


def test_sampler_honors_configured_home_for_activated_database(tmp_path, monkeypatch):
    from tcp import secure_db
    from tcp.storage import ensure_schema
    from tcp.sample.psutil_sampler import run_sample
    root = tmp_path / "configured"; (root / "db").mkdir(parents=True)
    with sqlite3.connect(root / "db" / "tcp.db") as db:
        ensure_schema(db)
    key = "b3" * 32
    dest = secure_db.activate_encryption(root, key, guard=lambda _: None)
    monkeypatch.setattr(secure_db, "get_key", lambda: key)
    monkeypatch.setenv("TCP_HOME", str(root))
    result = run_sample(proc_iter=lambda: [])
    assert result.db_path == dest
