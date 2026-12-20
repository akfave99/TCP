#!/bin/sh
# Exercise the lifecycle with synthetic input and an isolated temporary home.
# The sampler reads the current process table but never moves the user's data.
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

export TCP_RUN_E2E=1
exec uv run pytest -q tests/test_e2e_smoke.py
