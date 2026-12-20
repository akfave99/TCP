"""Tests for the T7 local-LLM analyzer: loopback guard, redaction,
Ollama backend, and the ``ask`` / ``doctor`` CLI commands."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from tcp.ask import _redact_prompt
from tcp.ask.backends import BackendError, OllamaBackend
from tcp.ask.cli import ask as ask_cmd
from tcp.ask.cli import doctor as doctor_cmd
from tcp.ask.net_guard import LocalOnlyError, assert_loopback


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


# ---------------------- assert_loopback ----------------------

def test_assert_loopback_rejects_remote_host() -> None:
    with pytest.raises(LocalOnlyError) as exc:
        assert_loopback("https://api.openai.com/v1")
    assert "api.openai.com" in str(exc.value)


def test_assert_loopback_rejects_dns_name_pointing_to_loopback() -> None:
    with pytest.raises(LocalOnlyError):
        assert_loopback("http://example.com:11434")


def test_assert_loopback_accepts_localhost() -> None:
    assert_loopback("http://localhost:11434")


def test_assert_loopback_accepts_ipv4_loopback() -> None:
    assert_loopback("http://127.0.0.1:11434")


def test_assert_loopback_accepts_ipv6_loopback() -> None:
    assert_loopback("http://[::1]:11434")


def test_assert_loopback_rejects_empty() -> None:
    with pytest.raises(LocalOnlyError):
        assert_loopback("")


# ---------------------- _redact_prompt ----------------------

def test_redact_prompt_strips_user_home() -> None:
    assert _redact_prompt("/Users/alice/foo") == "~/foo"


def test_redact_prompt_replaces_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tcp.ask.prompt.socket.gethostname", lambda: "macbook-alice")
    assert _redact_prompt("hello macbook-alice from /Users/bob/x") == (
        "hello <host> from ~/x"
    )


def test_redact_prompt_handles_non_string() -> None:
    assert _redact_prompt(None) is None  # type: ignore[arg-type]


# ---------------------- OllamaBackend ----------------------

class _FakeResponse:
    def __init__(self, status_code: int, payload: dict | None = None,
                 text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> dict:
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class _FakeClient:
    """Captures requests for assertion. Mimics httpx.Client context manager."""

    def __init__(self, response: _FakeResponse) -> None:
        self.response = response
        self.calls: list[tuple[str, str, dict | None]] = []

    def __enter__(self) -> _FakeClient:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def get(self, url: str) -> _FakeResponse:
        self.calls.append(("GET", url, None))
        return self.response

    def post(self, url: str, json: dict | None = None) -> _FakeResponse:
        self.calls.append(("POST", url, json))
        return self.response


def test_ollama_backend_rejects_non_loopback() -> None:
    with pytest.raises(LocalOnlyError):
        OllamaBackend(endpoint="http://api.openai.com", model="x")


def test_ollama_backend_generate_posts_to_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeClient(_FakeResponse(200, {"response": "hello world"}))
    monkeypatch.setattr(
        "tcp.ask.backends._client", lambda timeout: fake
    )
    backend = OllamaBackend("http://127.0.0.1:11434", "llama3.2:3b")
    out = backend.generate("q", system="s")
    assert out == "hello world"
    assert fake.calls == [
        ("POST", "http://127.0.0.1:11434/api/generate",
         {"model": "llama3.2:3b", "prompt": "q", "stream": False, "system": "s"}),
    ]


def test_ollama_backend_generate_unreachable_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Boom:
        def __enter__(self) -> _Boom:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def post(self, *a: object, **kw: object) -> _FakeResponse:
            raise httpx.ConnectError("refused")

    monkeypatch.setattr("tcp.ask.backends._client", lambda timeout: _Boom())
    backend = OllamaBackend("http://127.0.0.1:11434", "m")
    with pytest.raises(BackendError):
        backend.generate("q")


def test_ollama_backend_list_models_parses_tags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeClient(_FakeResponse(200, {"models": [
        {"name": "llama3.2:3b"}, {"name": "qwen2.5:7b"}, {"other": 1},
    ]}))
    monkeypatch.setattr(
        "tcp.ask.backends._client", lambda timeout: fake
    )
    backend = OllamaBackend("http://127.0.0.1:11434", "llama3.2:3b")
    assert backend.list_models() == ["llama3.2:3b", "qwen2.5:7b"]


# ---------------------- ask CLI ----------------------

def test_ask_cli_prints_model_output(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict = {}

    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            self.endpoint = "http://127.0.0.1:11434"
            self.model = "llama3.2:3b"

        def generate(self, prompt: str, system: str | None = None) -> str:
            captured["prompt"] = prompt
            captured["system"] = system
            return "  the answer is 42  "

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(ask_cmd, ["show", "me", "top", "processes"])
    assert result.exit_code == 0, result.output
    assert "the answer is 42" in result.output
    assert "User question: show me top processes" in captured["prompt"]
    assert "Local TCP data (redacted)" in captured["prompt"]
    assert captured["system"] and "TCP" in captured["system"]


def test_ask_cli_redacts_user_home_in_prompt(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict = {}

    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def generate(self, prompt: str, system: str | None = None) -> str:
            captured["prompt"] = prompt
            return "ok"

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(ask_cmd, ["did", "/Users/alice/foo", "leak?"])
    assert result.exit_code == 0, result.output
    assert "/Users/alice/" not in captured["prompt"]


def test_ask_cli_backend_error_is_clean_message(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def generate(self, prompt: str, system: str | None = None) -> str:
            raise BackendError("connection refused")

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(ask_cmd, ["hello"])
    assert result.exit_code != 0
    assert "ollama" in result.output.lower() or "local llm" in result.output.lower()


# ---------------------- doctor CLI ----------------------

def test_doctor_reports_pass_when_model_present(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def list_models(self) -> list[str]:
            return ["llama3.2:3b", "qwen2.5:7b"]

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(doctor_cmd, [])
    assert result.exit_code == 0, result.output
    assert "[PASS] llm_endpoint_loopback" in result.output
    assert "[PASS] llm_ollama_reachable" in result.output
    assert "[PASS] llm_model_present" in result.output


def test_doctor_fails_when_ollama_unreachable(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def list_models(self) -> list[str]:
            raise BackendError("connection refused")

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(doctor_cmd, [])
    assert result.exit_code != 0
    assert "[FAIL] llm_ollama_reachable" in result.output


def test_doctor_fails_when_endpoint_not_loopback(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "tcp.ask.cli._llm_config",
        lambda: {"backend": "ollama",
                 "endpoint": "http://api.openai.com",
                 "model": "llama3.2:3b"},
    )
    runner = CliRunner()
    result = runner.invoke(doctor_cmd, [])
    assert result.exit_code != 0
    assert "[FAIL] llm_endpoint_loopback" in result.output


def test_doctor_fails_when_model_missing_from_local_list(
    home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Stub:
        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def list_models(self) -> list[str]:
            return ["other:1b"]

    monkeypatch.setattr("tcp.ask.cli.OllamaBackend", _Stub)
    runner = CliRunner()
    result = runner.invoke(doctor_cmd, [])
    assert result.exit_code != 0
    assert "[FAIL] llm_model_present" in result.output


# ---------------------- httpx default config ----------------------

def test_backend_client_disables_env_proxies() -> None:
    """The httpx.Client built by _client must ignore env proxies."""
    from tcp.ask.backends import _client

    with _client(timeout=1.0) as c:
        assert c.trust_env is False


# ---------------------- ensure imports ok ----------------------

def test_ask_module_exports() -> None:
    import tcp.ask as mod

    assert hasattr(mod, "LocalOnlyError")
    assert hasattr(mod, "assert_loopback")
    assert hasattr(mod, "_redact_prompt")

