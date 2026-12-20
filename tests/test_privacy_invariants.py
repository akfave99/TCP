"""Privacy invariants — locks in the project's privacy specification.

These tests should ALL pass on a clean main but FAIL LOUDLY on any
regression (a new outbound import, a telemetry dependency, a non-loopback
default, etc.). Treat this file as the project's privacy spec.
"""

from __future__ import annotations

import ast
import stat
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner

import tcp

# --------------- shared helpers ---------------

_PKG_ROOT = Path(tcp.__file__).resolve().parent
_REPO_ROOT = _PKG_ROOT.parent
_ASK_ROOT = (_PKG_ROOT / "ask").resolve()

# Network/RPC modules that may not appear anywhere in tcp.* except ask/.
_NET_FORBIDDEN_ANYWHERE = {
    "requests", "aiohttp", "grpc", "grpcio",
    "websocket", "websockets",
    "smtplib", "ftplib", "paramiko", "fabric",
}
# Inside ask/ we additionally allow exactly httpx + urllib.
_NET_ASK_EXTRA_FORBIDDEN = {"httpx", "urllib"}
_TELEMETRY_FORBIDDEN = {
    "sentry_sdk", "posthog", "mixpanel", "segment",
    "datadog", "newrelic", "amplitude",
}


def _iter_py_modules(root: Path):
    for p in root.rglob("*.py"):
        if "__pycache__" in p.parts:
            continue
        yield p


def _imports_in(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module.split(".")[0])
    return names


# --------------- import-tree invariants ---------------

def test_no_forbidden_imports_outside_ask() -> None:
    offenders: list[tuple[str, set[str]]] = []
    for py in _iter_py_modules(_PKG_ROOT):
        in_ask = _ASK_ROOT in py.resolve().parents
        imports = _imports_in(py)
        bad = imports & _NET_FORBIDDEN_ANYWHERE
        if not in_ask:
            bad = bad | (imports & _NET_ASK_EXTRA_FORBIDDEN)
        if bad:
            offenders.append((str(py.relative_to(_PKG_ROOT)), bad))
    assert not offenders, (
        "Forbidden network imports detected outside tcp/ask/: " + repr(offenders)
    )


def test_no_telemetry_packages() -> None:
    offenders: list[tuple[str, set[str]]] = []
    for py in _iter_py_modules(_PKG_ROOT):
        bad = _imports_in(py) & _TELEMETRY_FORBIDDEN
        if bad:
            offenders.append((str(py.relative_to(_PKG_ROOT)), bad))
    assert not offenders, f"Telemetry packages imported: {offenders!r}"


def test_endpoint_loopback_only_in_config() -> None:
    """The default config's llm.endpoint must be a loopback host."""
    from tcp.ask.net_guard import assert_loopback
    from tcp.config import DEFAULT_CONFIG_TOML

    cfg = tomllib.loads(DEFAULT_CONFIG_TOML)
    endpoint = cfg["llm"]["endpoint"]
    assert_loopback(endpoint)  # raises LocalOnlyError on regression


def test_pyproject_no_known_telemetry_deps() -> None:
    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text("utf-8"))
    suspects = _TELEMETRY_FORBIDDEN | {"sentry-sdk", "new-relic"}
    deps = list(pyproject.get("project", {}).get("dependencies", []))
    for group in pyproject.get("dependency-groups", {}).values():
        deps.extend(group)
    bad = [
        d for d in deps
        if any(d.lower().startswith(s) for s in (sn.replace("_", "-") for sn in suspects))
    ]
    assert not bad, f"Telemetry-suspect packages in pyproject.toml: {bad!r}"


# --------------- runtime invariants ---------------

@pytest.fixture
def spy_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


def test_redact_prompt_is_called_in_ask_flow(
    spy_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running `tcp ask` must not leak a /Users/<name>/ path to the backend."""
    from tcp.ask.cli import ask as ask_cmd

    captured: dict = {}

    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def generate(self, prompt: str, system: str | None = None) -> str:
            captured["prompt"] = prompt
            captured["system"] = system
            return "ok"

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(ask_cmd, ["leaked", "path", "/Users/foo/bar"])
    assert result.exit_code == 0, result.output
    assert "/Users/foo/bar" not in captured["prompt"]
    assert "/Users/foo/" not in captured["prompt"]


def test_storage_dirs_are_0700_after_init(spy_home: Path) -> None:
    from tcp.cli import status as status_cmd

    runner = CliRunner()
    result = runner.invoke(status_cmd, [])
    assert result.exit_code == 0, result.output
    assert spy_home.exists()
    for d in (spy_home, spy_home / "snapshots", spy_home / "db", spy_home / "logs"):
        assert d.is_dir()
        assert stat.S_IMODE(d.stat().st_mode) == 0o700, (
            f"{d} mode != 0o700"
        )
    cfg_path = spy_home / "config.toml"
    assert cfg_path.exists()
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600


def test_plist_template_has_no_hardcoded_user(tmp_path: Path) -> None:
    from tcp.watch.launchd import render_plist

    fake_home = tmp_path / "fakehome"
    fake_home.mkdir()
    spy = fake_home / ".tcp"
    rendered = render_plist(
        home=fake_home, tcp_home=spy,
        program_args=["/opt/tcp/bin/tcp", "watch", "run"],
    )
    assert "/Users/" not in rendered, (
        "plist template leaks /Users/ — privacy invariant violated"
    )


def test_alerts_jsonl_lines_contain_no_user_paths(
    spy_home: Path,
) -> None:
    from tcp.alert.sinks import LogSink
    from tcp.detect import Anomaly

    spy_home.mkdir(parents=True, exist_ok=True)
    (spy_home / "logs").mkdir(parents=True, exist_ok=True)
    sink = LogSink()
    anomaly = Anomaly(
        snapshot_id=1,
        process_name="leaky /Users/test/bin/foo",
        pid=999,
        rule="example_rule",
        severity="warn",
        score=1.0,
        message="found /Users/test/secret.txt in argv",
    )
    sink.emit(anomaly)
    text = sink.path.read_text(encoding="utf-8")
    assert text.strip(), "log sink wrote no lines"
    assert "/Users/" not in text, f"alerts.jsonl leaks /Users/ paths: {text!r}"
    assert stat.S_IMODE(sink.path.stat().st_mode) == 0o600

