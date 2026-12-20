"""Tests for the T8 launchd scheduler package."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.watch import launchd, runner


def _ok(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr="",
    )


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


# ---------------------- plist rendering ----------------------


def test_render_plist_contains_required_keys(tmp_path: Path) -> None:
    fake_home = tmp_path / "fakehome"
    spy_home = fake_home / ".tcp"
    xml = launchd.render_plist(
        home=fake_home, tcp_home=spy_home,
        program_args=["/usr/local/bin/tcp", "watch", "run"],
    )
    assert "<key>Label</key>" in xml
    assert "<string>com.akfave99.tcp.sampler</string>" in xml
    assert "<key>StartCalendarInterval</key>" in xml
    assert "<key>StartInterval</key>" not in xml
    assert "<key>RunAtLoad</key>\n    <false/>" in xml
    assert "<key>KeepAlive</key>\n    <false/>" in xml
    assert "<key>AbandonProcessGroup</key>\n    <true/>" in xml
    assert "<key>TCP_HOME</key>" in xml
    assert str(spy_home) in xml
    assert "launchd.out" in xml
    assert "launchd.err" in xml


def test_render_plist_template_has_no_hardcoded_user_or_host() -> None:
    """Render with synthetic neutral paths — output must reflect only the
    inputs (proving the source template has no baked-in user/host)."""
    xml = launchd.render_plist(
        home=Path("/opt/fake-home"),
        tcp_home=Path("/opt/fake-home/data"),
        program_args=["/opt/tcp/bin/tcp", "watch", "run"],
    )
    assert "/opt/fake-home/data" in xml
    assert "/opt/tcp/bin/tcp" in xml
    # No /Users/ path leaks in when caller does not pass one.
    assert "/Users/" not in xml
    # No localhost / hostname leaks in either.
    import socket as _socket
    assert _socket.gethostname() not in xml


def test_plist_path_uses_user_library() -> None:
    p = launchd.plist_path()
    assert p.name == "com.akfave99.tcp.sampler.plist"
    assert p.parent.name == "LaunchAgents"
    assert p.parent.parent.name == "Library"


# ---------------------- install / uninstall ----------------------


def test_install_writes_plist_and_calls_bootstrap(home: Path, tmp_path: Path) -> None:
    fake_home = tmp_path / "h"
    mock = MagicMock(return_value=_ok())
    info = launchd.install(
        home=fake_home, tcp_home=home,
        times=[(9, 0), (21, 0)], runner=mock,
    )
    plist = launchd.plist_path(fake_home)
    assert plist.exists()
    import stat as _stat
    assert _stat.S_IMODE(plist.stat().st_mode) == launchd.PLIST_MODE  # 0o644
    # Three calls: legacy-bootout, current-bootout (idempotent), bootstrap.
    assert mock.call_count == 3
    legacy_argv = mock.call_args_list[0][0][0]
    assert legacy_argv == [
        "launchctl", "bootout", f"gui/{os.getuid()}/{launchd.LEGACY_LABEL}",
    ]
    bootstrap_argv = mock.call_args_list[-1][0][0]
    assert bootstrap_argv[:2] == ["launchctl", "bootstrap"]
    assert bootstrap_argv[2] == f"gui/{os.getuid()}"
    assert bootstrap_argv[3] == str(plist)
    assert info["returncode"] == 0
    assert info["label"] == "com.akfave99.tcp.sampler"
    assert info["legacy_label"] == "com.spyshoot.sampler"


def test_install_pre_creates_log_files_with_mode_0600(home: Path, tmp_path: Path) -> None:
    fake_home = tmp_path / "h2"
    mock = MagicMock(return_value=_ok())
    launchd.install(home=fake_home, tcp_home=home, runner=mock)
    import stat as _stat
    out_p = launchd.stdout_log(home)
    err_p = launchd.stderr_log(home)
    assert out_p.exists() and err_p.exists()
    assert _stat.S_IMODE(out_p.stat().st_mode) == 0o600
    assert _stat.S_IMODE(err_p.stat().st_mode) == 0o600


def test_uninstall_calls_bootout_and_removes_plist(home: Path, tmp_path: Path) -> None:
    fake_home = tmp_path / "h3"
    mock = MagicMock(return_value=_ok())
    launchd.install(home=fake_home, tcp_home=home, runner=mock)
    plist = launchd.plist_path(fake_home)
    assert plist.exists()
    mock.reset_mock()
    info = launchd.uninstall(home=fake_home, runner=mock)
    assert not plist.exists()
    assert info["removed"] is True
    assert mock.call_count == 1
    argv = mock.call_args[0][0]
    assert argv == [
        "launchctl", "bootout", f"gui/{os.getuid()}/com.akfave99.tcp.sampler",
    ]


def test_status_parses_launchctl_list_output() -> None:
    sample = (
        '{\n'
        '\t"Label" = "com.akfave99.tcp.sampler";\n'
        '\t"LastExitStatus" = 0;\n'
        '\t"PID" = 12345;\n'
        '};\n'
    )
    mock = MagicMock(return_value=_ok(stdout=sample))
    info = launchd.status(runner=mock)
    assert info["loaded"] is True
    assert info["last_exit_status"] == "0"
    assert info["pid"] == "12345"


# ---------------------- watch CLI surface ----------------------


def test_watch_help_lists_all_subcommands(home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["watch", "--help"])
    assert result.exit_code == 0, result.output
    for sub in ("install", "uninstall", "status", "run"):
        assert sub in result.output


# ---------------------- runner robustness ----------------------


def test_run_job_calls_all_three_even_if_first_raises(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[str] = []

    def boom(*a, **kw):
        calls.append("sample")
        raise RuntimeError("psutil down")

    def fake_build(*a, **kw):
        calls.append("baseline")
        return {"rows_upserted": 0}

    def fake_detect(*a, **kw):
        calls.append("detect")
        return []

    import tcp.watch.runner as r
    monkeypatch.setattr("tcp.sample.run_sample", boom)
    monkeypatch.setattr("tcp.baseline.build", fake_build)
    monkeypatch.setattr("tcp.detect.detect", fake_detect)

    results = r.run_job(notify=False, log=False)
    assert calls == ["sample", "baseline", "detect"]
    assert results["sample"]["ok"] is False
    assert "RuntimeError" in results["sample"]["error"]
    assert results["baseline"]["ok"] is True
    assert results["analyze"]["ok"] is True
    out = capsys.readouterr().out
    assert "tcp watch run" in out
    assert "sample=ERR" in out


# ---------------------- JSONL dedup across two runs ----------------------


def _seed_anomaly_snapshot(home: Path) -> None:
    """Create a snapshot + baseline that guarantees an anomaly on detect()."""
    from tcp.storage import connect, ensure_schema
    home.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        ensure_schema(conn)
        conn.execute(
            "INSERT INTO snapshots (source, captured_at, host, row_count, sha256)"
            " VALUES (?, ?, ?, ?, ?)",
            ("psutil", "2026-05-17T00:00:00Z", "h", 1, "deadbeef"),
        )
        sid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute(
            "INSERT INTO processes (snapshot_id, pid, name, user, mem_bytes,"
            "  cpu_pct, threads, ports, energy_impact, parent_pid, raw_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, 99, "spike", "fixture-user", 500 * 1024 * 1024, 90.0, 5,
             None, None, 1, "{}"),
        )
        conn.execute(
            "INSERT INTO baselines (process_name, source, metric, mean, stddev,"
            "  p50, p95, sample_count, first_seen, last_seen, computed_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("spike", "psutil", "mem_mb", 10.0, 1.0, 10.0, 11.0, 20,
             "2026-05-01T00:00:00Z", "2026-05-16T00:00:00Z",
             "2026-05-17T00:00:00Z"),
        )
        conn.commit()
    finally:
        conn.close()


def test_watch_run_does_not_grow_alerts_jsonl_on_repeated_runs(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Replace the sample + baseline steps with no-ops so the same snapshot
    # is analyzed twice and only the dedup behavior is under test.
    monkeypatch.setattr("tcp.sample.run_sample", lambda *a, **k: None)
    monkeypatch.setattr("tcp.baseline.build", lambda *a, **k: {"rows_upserted": 0})
    _seed_anomaly_snapshot(home)

    from tcp.alert.sinks import LogSink
    log_path = LogSink().path

    runner.run_job(notify=False, log=True)
    assert log_path.exists(), "first run must have produced at least one JSONL line"
    first_count = sum(1 for _ in log_path.open("r", encoding="utf-8"))
    assert first_count >= 1

    runner.run_job(notify=False, log=True)
    second_count = sum(1 for _ in log_path.open("r", encoding="utf-8"))
    assert second_count == first_count, (
        f"alerts.jsonl grew on a duplicate run: {first_count} -> {second_count}"
    )


def test_detect_only_new_returns_empty_on_second_call(home: Path) -> None:
    from tcp.detect import detect

    _seed_anomaly_snapshot(home)
    first = detect(only_new=True)
    assert len(first) >= 1
    second = detect(only_new=True)
    assert second == []



# ---------------------- T11: twice-daily schedule ----------------------


def test_render_plist_serializes_two_calendar_intervals(tmp_path: Path) -> None:
    """Plist must contain a StartCalendarInterval array with the right
    Hour/Minute dicts, parseable by plistlib."""
    import plistlib

    fake_home = tmp_path / "fh"
    xml = launchd.render_plist(
        home=fake_home, tcp_home=fake_home / ".tcp",
        times=[(9, 0), (21, 0)],
        program_args=["/usr/local/bin/tcp", "watch", "run"],
    )
    assert "<key>StartCalendarInterval</key>" in xml
    parsed = plistlib.loads(xml.encode("utf-8"))
    sci = parsed["StartCalendarInterval"]
    assert isinstance(sci, list) and len(sci) == 2
    assert sci[0] == {"Hour": 9, "Minute": 0}
    assert sci[1] == {"Hour": 21, "Minute": 0}
    assert "StartInterval" not in parsed


def test_render_plist_accepts_custom_times(tmp_path: Path) -> None:
    import plistlib

    fake_home = tmp_path / "fh"
    xml = launchd.render_plist(
        home=fake_home, tcp_home=fake_home / ".tcp",
        times=[(8, 0), (20, 0)],
        program_args=["/usr/local/bin/tcp", "watch", "run"],
    )
    parsed = plistlib.loads(xml.encode("utf-8"))
    sci = parsed["StartCalendarInterval"]
    assert [(d["Hour"], d["Minute"]) for d in sci] == [(8, 0), (20, 0)]


def test_install_cli_round_trip_persists_times(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """install --at 08:00 --at 20:00 → config.toml has those → reinstall
    with no flags → plist still has 08:00 and 20:00."""
    import plistlib

    fake_home = tmp_path / "h_rt"
    monkeypatch.setattr(launchd, "plist_path", lambda home=None: fake_home / "plist.plist")
    monkeypatch.setattr("subprocess.run", lambda *a, **k: _ok())

    runner_cli = CliRunner()
    r1 = runner_cli.invoke(
        cli.main, ["watch", "install", "--at", "08:00", "--at", "20:00"]
    )
    assert r1.exit_code == 0, r1.output

    from tcp.config import load_config
    cfg = load_config()
    assert cfg["watch"]["times"] == ["08:00", "20:00"]

    r2 = runner_cli.invoke(cli.main, ["watch", "install"])
    assert r2.exit_code == 0, r2.output

    plist = fake_home / "plist.plist"
    parsed = plistlib.loads(plist.read_bytes())
    sci = parsed["StartCalendarInterval"]
    assert [(d["Hour"], d["Minute"]) for d in sci] == [(8, 0), (20, 0)]


def test_install_cli_rejects_invalid_time(home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["watch", "install", "--at", "25:00"])
    assert result.exit_code != 0
    assert "25:00" in result.output or "HH:MM" in result.output


def test_install_cli_rejects_too_many_times(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("subprocess.run", lambda *a, **k: _ok())
    result = CliRunner().invoke(
        cli.main,
        ["watch", "install",
         "--at", "09:00", "--at", "09:30", "--at", "10:00",
         "--at", "10:30", "--at", "11:00"],
    )
    assert result.exit_code != 0
    assert "5" in result.output or "maximum" in result.output


def test_watch_status_prints_next_runs(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("subprocess.run", lambda *a, **k: _ok(stdout=""))
    # Pre-seed times via the CLI install path so config is populated.
    from tcp.config import set_watch_times
    set_watch_times(["09:00", "21:00"])
    result = CliRunner().invoke(cli.main, ["watch", "status"])
    assert result.exit_code == 0, result.output
    assert "Next runs: 09:00, 21:00" in result.output


def test_watch_run_defaults_notify_and_log(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`tcp watch run` (no flags) emits a macOS notification and
    appends to alerts.jsonl when a warn-severity anomaly is detected."""
    monkeypatch.setattr("tcp.sample.run_sample", lambda *a, **k: None)
    monkeypatch.setattr(
        "tcp.baseline.build", lambda *a, **k: {"rows_upserted": 0}
    )
    _seed_anomaly_snapshot(home)

    osascript_calls: list[list[str]] = []

    def fake_subprocess_run(argv, *a, **k):
        osascript_calls.append(list(argv))
        return _ok()

    monkeypatch.setattr("subprocess.run", fake_subprocess_run)

    result = CliRunner().invoke(cli.main, ["watch", "run"])
    assert result.exit_code == 0, result.output

    from tcp.alert.sinks import LogSink
    log_path = LogSink().path
    assert log_path.exists(), "alerts.jsonl should have been written by default"
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) >= 1

    # At least one osascript invocation for the warn-severity anomaly.
    assert any(
        argv and argv[0] == "osascript" for argv in osascript_calls
    ), f"expected osascript call, got {osascript_calls!r}"


def test_set_watch_times_rewrites_section(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`set_watch_times` should replace the [watch] section without
    clobbering other sections or trailing config keys."""
    import tomllib

    from tcp.config import ensure_config, set_watch_times
    path = ensure_config()
    set_watch_times(["07:30", "19:30"])
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert data["watch"]["times"] == ["07:30", "19:30"]
    # Other sections survived the rewrite.
    assert "llm" in data and data["llm"]["backend"] == "ollama"
    assert "sampling" in data


def test_bundled_scheduler_uses_app_notifications(tmp_path, monkeypatch):
    from tcp.watch import launchd
    app_bin = tmp_path / "TCP.app" / "Contents" / "Resources" / "tcp-cli"
    app_bin.parent.mkdir(parents=True)
    app_bin.touch()
    link = tmp_path / "tcp"
    link.symlink_to(app_bin)
    monkeypatch.setattr(launchd.shutil, "which", lambda _: str(link))
    assert launchd._resolve_program_args() == [str(link), "watch", "run", "--no-notify"]
