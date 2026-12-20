"""Click commands for ``tcp ask`` and ``tcp doctor``."""

from __future__ import annotations

import json as _json

import click

from ..config import load_config
from ..doctor import run_checks
from .backends import BackendError, OllamaBackend
from .context import build_context
from .net_guard import LocalOnlyError, assert_loopback
from .prompt import SYSTEM_PROMPT, _redact_prompt, build_prompt


def _llm_config() -> dict:
    cfg = load_config()
    section = cfg.get("llm") or {}
    backend = str(section.get("backend") or "ollama")
    endpoint = section.get("endpoint")
    if not endpoint:
        host = section.get("host") or "127.0.0.1"
        port = int(section.get("port") or 11434)
        endpoint = f"http://{host}:{port}"
    model = str(section.get("model") or "")
    return {"backend": backend, "endpoint": str(endpoint), "model": model}


def _make_backend() -> OllamaBackend:
    cfg = _llm_config()
    if cfg["backend"] != "ollama":
        raise click.ClickException(
            f"Unsupported llm.backend={cfg['backend']!r}. Only 'ollama' is supported."
        )
    if not cfg["model"]:
        raise click.ClickException(
            "llm.model is empty in config. Set it (e.g. 'llama3.2:3b') and run "
            "`ollama pull <model>`."
        )
    return OllamaBackend(endpoint=cfg["endpoint"], model=cfg["model"])


@click.command("ask")
@click.argument("question", nargs=-1, required=True)
def ask(question: tuple[str, ...]) -> None:
    """Ask the local LLM about your TCP data."""
    q = " ".join(question).strip()
    if not q:
        raise click.ClickException("ask: question is empty")
    try:
        backend = _make_backend()
        context = build_context(q)
        prompt = build_prompt(q, context)
        system = _redact_prompt(SYSTEM_PROMPT)
        answer = backend.generate(prompt, system=system)
    except LocalOnlyError as exc:
        raise click.ClickException(str(exc)) from exc
    except BackendError as exc:
        raise click.ClickException(
            f"local LLM unavailable: {exc}\n"
            "Hint: run `ollama serve` and `ollama pull <model>`."
        ) from exc
    click.echo(answer.strip())


def _llm_checks() -> list[dict]:
    """Run the original LLM-focused doctor checks and return CheckResult dicts."""
    from ..doctor import CheckResult

    cfg = _llm_config()
    endpoint = cfg["endpoint"]
    model = cfg["model"]
    out: list[CheckResult] = []

    try:
        assert_loopback(endpoint)
        out.append(CheckResult("llm_endpoint_loopback", "PASS", endpoint))
    except LocalOnlyError as exc:
        out.append(CheckResult("llm_endpoint_loopback", "FAIL", str(exc)))
        out.append(CheckResult(
            "llm_ollama_reachable", "SKIP", "skipped (endpoint not loopback)",
        ))
        out.append(CheckResult(
            "llm_model_present", "SKIP", "skipped (endpoint not loopback)",
        ))
        return [c.as_dict() for c in out]

    if not model:
        out.append(CheckResult(
            "llm_model_configured", "FAIL", "llm.model is empty in config.toml",
        ))
    else:
        out.append(CheckResult("llm_model_configured", "PASS", model))

    backend = OllamaBackend(endpoint=endpoint, model=model or "unset")
    try:
        models = backend.list_models()
        out.append(CheckResult(
            "llm_ollama_reachable", "PASS", f"{len(models)} model(s) loaded",
        ))
    except BackendError as exc:
        out.append(CheckResult("llm_ollama_reachable", "FAIL", str(exc)))
        pull_target = model or "<model>"
        out.append(CheckResult(
            "llm_model_present", "SKIP",
            f"skipped (server unreachable). Hint: `ollama serve && ollama pull {pull_target}`.",
        ))
        return [c.as_dict() for c in out]

    if model:
        present = any(m == model or m.startswith(model + ":") for m in models)
        if present:
            out.append(CheckResult("llm_model_present", "PASS", model))
        else:
            out.append(CheckResult(
                "llm_model_present", "FAIL",
                f"{model!r} not in local list. Run `ollama pull {model}`.",
            ))
    return [c.as_dict() for c in out]


@click.command("doctor")
@click.option("--json", "as_json", is_flag=True, help="Emit results as JSON.")
def doctor(as_json: bool) -> None:
    """Report on local privacy invariants + LLM setup. Exits 1 on FAIL/WARN."""
    results = run_checks() + _llm_checks()
    failed = any(r["status"] in ("FAIL", "WARN") for r in results)
    if as_json:
        click.echo(_json.dumps({"checks": results, "ok": not failed}, indent=2))
    else:
        name_w = max((len(r["name"]) for r in results), default=10)
        for r in results:
            detail = r.get("detail") or ""
            click.echo(f"[{r['status']}] {r['name'].ljust(name_w)}  {detail}")
    if failed:
        raise SystemExit(1)

