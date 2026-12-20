from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import shark_helper


def test_no_captures_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="no .pcap"):
        shark_helper._gather_epochs(tmp_path)


def test_unreadable_capture_does_not_produce_false_negative(tmp_path, monkeypatch, capsys):
    (tmp_path / "bad.pcap").touch()
    entry = object()
    monkeypatch.setattr(shark_helper, "load_flagged", lambda *a, **k: [entry])
    monkeypatch.setattr(shark_helper, "resolve_snapshot_times", lambda a, b: a)
    monkeypatch.setattr(shark_helper, "filter_by_since", lambda a, b: a)
    monkeypatch.setattr(shark_helper, "tshark_frame_epochs", lambda p: (_ for _ in ()).throw(RuntimeError("bad capture")))
    monkeypatch.setattr(shark_helper, "write_correlation", lambda *a: pytest.fail("should not write incomplete correlations"))
    assert shark_helper.main(["--pcap-dir", str(tmp_path)]) == 2
    assert "incomplete capture analysis" in capsys.readouterr().err
