"""Tests for the T6 alerting sinks and CLI wiring."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.alert import Anomaly, LogSink, MacNotificationSink, TerminalSink, _redact


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


def _mk(severity: str = "alert", message: str = "ok", score: float | None = 4.2) -> Anomaly:
    return Anomaly(
        snapshot_id=1, process_name="MyProc", pid=42, rule="ZSCORE_MEM",
        severity=severity, score=score, message=message,
    )


# ---------------------- _redact ----------------------

def test_redact_strips_user_home() -> None:
    assert _redact("/Users/alice/foo") == "~/foo"


def test_redact_handles_nested_paths() -> None:
    src = "opened /Users/bob/.tcp/db.sqlite now"
    assert _redact(src) == "opened ~/.tcp/db.sqlite now"


def test_redact_noop_on_plain_strings() -> None:
    assert _redact("normal text") == "normal text"
    assert _redact("") == ""


# ---------------------- MacNotificationSink ----------------------

def test_mac_sink_does_not_fire_for_info(monkeypatch: pytest.MonkeyPatch) -> None:
    mock = MagicMock()
    monkeypatch.setattr("tcp.alert.sinks.subprocess.run", mock)
    MacNotificationSink().emit(_mk(severity="info"))
    assert mock.call_count == 0


def test_mac_sink_fires_for_warn_and_alert(monkeypatch: pytest.MonkeyPatch) -> None:
    mock = MagicMock()
    monkeypatch.setattr("tcp.alert.sinks.subprocess.run", mock)
    # Lower the threshold to "warn" so both severities fire — preserves
    # the historical assertion that warn+alert can both pass through.
    sink = MacNotificationSink(min_severity="warn")
    sink.emit(_mk(severity="warn", message="cpu spike"))
    sink.emit(_mk(severity="alert", message="mem spike"))
    assert mock.call_count == 2
    args0, _kw0 = mock.call_args_list[0]
    cmd = args0[0]
    assert cmd[0] == "osascript"
    assert cmd[1] == "-e"
    assert "display notification" in cmd[2]
    assert 'with title "TCP"' in cmd[2]
    assert "cpu spike" in cmd[2]


# ---------------------- T13: notify_min_severity threshold ----------------------


def test_mac_sink_default_threshold_is_alert_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default constructor must filter out info AND warn (emergencies only)."""
    mock = MagicMock()
    monkeypatch.setattr("tcp.alert.sinks.subprocess.run", mock)
    sink = MacNotificationSink()
    assert sink.min_severity == "alert"
    sink.emit(_mk(severity="info", message="nope"))
    sink.emit(_mk(severity="warn", message="still nope"))
    assert mock.call_count == 0
    sink.emit(_mk(severity="alert", message="fire"))
    assert mock.call_count == 1


@pytest.mark.parametrize(
    ("threshold", "expected_call_count"),
    [
        ("info", 3),   # info, warn, alert all pass
        ("warn", 2),   # warn + alert pass; info dropped
        ("alert", 1),  # only alert passes
    ],
)
def test_mac_sink_threshold_filters_per_severity(
    threshold: str, expected_call_count: int, monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock = MagicMock()
    monkeypatch.setattr("tcp.alert.sinks.subprocess.run", mock)
    sink = MacNotificationSink(min_severity=threshold)
    for sev in ("info", "warn", "alert"):
        sink.emit(_mk(severity=sev, message=f"{sev}-msg"))
    assert mock.call_count == expected_call_count


def test_migrate_adds_notify_min_severity_to_legacy_alert_section(
    home: Path,
) -> None:
    """Existing [alert] section lacking the key gets it added by migrate."""
    import tomllib

    from tcp.config import config_path, ensure_config, migrate_config

    ensure_config()
    path = config_path()
    # Simulate a pre-T13 config: rewrite the file without notify_min_severity.
    legacy = (
        "[sampling]\ninterval_minutes = 10\n\n"
        "[alert]\nnotify = false\nlog = true\n"
    )
    path.write_text(legacy, encoding="utf-8")
    added = migrate_config(path)
    raw = path.read_text(encoding="utf-8")
    data = tomllib.loads(raw)
    assert data["alert"].get("notify_min_severity") == "alert"
    assert "alert.notify_min_severity" in added or any(
        "alert" in name for name in added
    )
    # Idempotent: a second migrate should be a no-op.
    second = migrate_config(path)
    assert second == []


def test_watch_install_notify_min_flag_persists(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`tcp watch install --notify-min warn` persists to config."""
    import subprocess
    import tomllib

    from tcp.config import config_path
    from tcp.watch import launchd

    monkeypatch.setattr(
        launchd, "plist_path",
        lambda home=None: Path(str(home or "")) / "ignored.plist"
        if home else home  # falls back to default below
    )
    # Provide a deterministic plist target.
    target_plist = home.parent / "test.plist"
    monkeypatch.setattr(launchd, "plist_path", lambda home=None: target_plist)
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        ),
    )
    result = CliRunner().invoke(
        cli.main, ["watch", "install", "--notify-min", "warn"]
    )
    assert result.exit_code == 0, result.output
    data = tomllib.loads(config_path().read_text(encoding="utf-8"))
    assert data["alert"]["notify_min_severity"] == "warn"


def test_mac_sink_truncates_message_at_120_chars(monkeypatch: pytest.MonkeyPatch) -> None:
    mock = MagicMock()
    monkeypatch.setattr("tcp.alert.sinks.subprocess.run", mock)
    long_msg = "x" * 300
    MacNotificationSink().emit(_mk(severity="alert", message=long_msg))
    script = mock.call_args[0][0][2]
    body = script.split('"', 2)[1]
    assert len(body) <= 120
    assert body.endswith("\u2026")


def test_mac_sink_redacts_user_home(monkeypatch: pytest.MonkeyPatch) -> None:
    mock = MagicMock()
    monkeypatch.setattr("tcp.alert.sinks.subprocess.run", mock)
    MacNotificationSink().emit(_mk(severity="alert", message="from /Users/alice/foo bad"))
    script = mock.call_args[0][0][2]
    assert "/Users/alice/" not in script
    assert "~/foo bad" in script


# ---------------------- LogSink ----------------------

def test_log_sink_writes_jsonl_with_mode_0600(home: Path) -> None:
    sink = LogSink()
    for i in range(3):
        sink.emit(Anomaly(
            snapshot_id=i, process_name="F", pid=i,
            rule="R", severity="warn", score=1.0, message="m",
        ))
    path = sink.path
    assert path.exists()
    lines = path.read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 3
    for line in lines:
        obj = json.loads(line)
        assert set(obj) >= {"snapshot_id", "process_name", "pid", "rule",
                            "severity", "score", "message"}
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_log_sink_redacts_user_home(home: Path) -> None:
    sink = LogSink()
    sink.emit(_mk(severity="warn", message="boot /Users/alice/x.log"))
    obj = json.loads(sink.path.read_text(encoding="utf-8").strip())
    assert "/Users/alice/" not in obj["message"]
    assert "~/x.log" in obj["message"]


def test_log_sink_creates_parent_dir_0700(tmp_path: Path) -> None:
    target = tmp_path / "fresh" / "alerts.jsonl"
    sink = LogSink(path=target)
    sink.emit(_mk(severity="warn"))
    assert target.parent.is_dir()
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


# ---------------------- TerminalSink ----------------------

def test_terminal_sink_contains_key_fields(capsys: pytest.CaptureFixture[str]) -> None:
    TerminalSink().emit(Anomaly(
        snapshot_id=1, process_name="MyProc", pid=5,
        rule="ZSCORE_CPU", severity="alert", score=3.5, message="hello",
    ))
    out = capsys.readouterr().out
    assert "MyProc" in out
    assert "ZSCORE_CPU" in out
    assert "ALERT" in out
    assert "3.50" in out


def test_terminal_sink_handles_none_score(capsys: pytest.CaptureFixture[str]) -> None:
    TerminalSink().emit(_mk(severity="info", score=None))
    out = capsys.readouterr().out
    assert "n/a" in out
    assert "MyProc" in out


# ---------------------- CLI wiring ----------------------

def test_cli_alerts_replay_no_table(home: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(cli.main, ["alerts", "replay"])
    assert result.exit_code == 0, result.output
    assert "0 anomalies emitted" in result.output


def test_cli_analyze_accepts_notify_and_log_flags(home: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(cli.main, ["analyze", "--log", "--help"])
    assert result.exit_code == 0
    assert "--notify" in result.output
    assert "--log" in result.output

