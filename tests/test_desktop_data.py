from __future__ import annotations

import importlib.util
import json
import sqlite3
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("desktop_data", Path(__file__).resolve().parent.parent / "desktop/data.py")
data = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(data)


def test_findings_read_existing_db_and_never_create_a_missing_one(tmp_path):
    path = tmp_path / "evidence #1?.db"
    with pytest.raises(FileNotFoundError):
        data.read_findings(path)
    assert not path.exists()
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE anomalies (id INTEGER, detected_at TEXT, process_name TEXT, pid INTEGER, rule TEXT, severity TEXT, message TEXT)")
        c.executemany("INSERT INTO anomalies VALUES (?, 't', 'p', 1, 'r', 'warn', 'm')", [(1,), (2,)])
    result = data.read_findings(path, limit=1)
    assert [row["id"] for row in result] == [2]


def test_json_lines_reports_bad_records_and_preserves_recent_order(tmp_path):
    path = tmp_path / "alerts.jsonl"
    path.write_text(json.dumps({"n": 1}) + "\ninvalid\n" + json.dumps({"n": 2}) + "\n")
    records, invalid = data.read_json_lines(path)
    assert records == [{"n": 2}, {"n": 1}]
    assert invalid == 1
