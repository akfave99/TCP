"""Shared test fixtures and isolation knobs."""

from __future__ import annotations

import os

# Prevent test runs from poking the developer's real macOS Keychain.
# Individual tests can still mock subprocess to exercise keychain
# behaviour (see tests/test_integrity.py).
os.environ.setdefault("TCP_KEYCHAIN_DISABLE", "1")

