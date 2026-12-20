"""LLM backends. Only Ollama is supported; no remote fallback exists."""

from __future__ import annotations

import httpx

from .net_guard import assert_loopback


class BackendError(RuntimeError):
    """Raised when the local LLM backend is unreachable or returns garbage."""


def _client(timeout: float) -> httpx.Client:
    """Return an httpx client that ignores env proxies."""
    return httpx.Client(timeout=timeout, trust_env=False)


class OllamaBackend:
    """Thin client for a local Ollama server (loopback only).

    Uses ``POST /api/generate`` with ``stream=False`` and returns the
    raw ``response`` text. Every request is preceded by an explicit
    :func:`assert_loopback` check on the configured endpoint.
    """

    def __init__(self, endpoint: str, model: str, timeout: float = 60.0) -> None:
        assert_loopback(endpoint)
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout = timeout

    def _url(self, path: str) -> str:
        url = f"{self.endpoint}{path}"
        assert_loopback(url)
        return url

    def list_models(self) -> list[str]:
        """Return tag names available from the local Ollama server."""
        url = self._url("/api/tags")
        try:
            with _client(self.timeout) as c:
                resp = c.get(url)
        except httpx.HTTPError as exc:
            raise BackendError(f"ollama unreachable at {self.endpoint}: {exc}") from exc
        if resp.status_code != 200:
            raise BackendError(
                f"ollama /api/tags returned HTTP {resp.status_code}"
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise BackendError("ollama /api/tags returned non-JSON") from exc
        models = data.get("models") or []
        names: list[str] = []
        for m in models:
            name = m.get("name") if isinstance(m, dict) else None
            if isinstance(name, str):
                names.append(name)
        return names

    def generate(self, prompt: str, system: str | None = None) -> str:
        """Send a single-turn prompt to the local model and return its text."""
        url = self._url("/api/generate")
        payload: dict[str, object] = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
        }
        if system:
            payload["system"] = system
        try:
            with _client(self.timeout) as c:
                resp = c.post(url, json=payload)
        except httpx.HTTPError as exc:
            raise BackendError(
                f"ollama unreachable at {self.endpoint}: {exc}"
            ) from exc
        if resp.status_code != 200:
            raise BackendError(
                f"ollama /api/generate returned HTTP {resp.status_code}: "
                f"{resp.text[:200]}"
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise BackendError("ollama /api/generate returned non-JSON") from exc
        text = data.get("response")
        if not isinstance(text, str):
            raise BackendError("ollama /api/generate missing 'response' string")
        return text

