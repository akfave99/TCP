"""Environment-variable aliasing for the rename from ``spyshoot``.

The package preferred ``SPYSHOOT_*`` env vars before T17a; after the
rename it reads ``TCP_*``. To keep one minor version of
backward-compatibility we honor the legacy names as a fallback and emit
a one-shot ``DeprecationWarning`` per legacy name when they are seen.
"""

from __future__ import annotations

import os
import warnings

_LEGACY_PREFIX = "SPYSHOOT_"
_NEW_PREFIX = "TCP_"
_warned: set[str] = set()


def _legacy_name(new_name: str) -> str | None:
    """Return the ``SPYSHOOT_*`` analogue of ``TCP_*`` if applicable."""
    if not new_name.startswith(_NEW_PREFIX):
        return None
    return _LEGACY_PREFIX + new_name[len(_NEW_PREFIX):]


def getenv(name: str, default: str | None = None) -> str | None:
    """Read ``name`` from the environment, falling back to its legacy alias.

    If ``name`` starts with ``TCP_`` and is unset, the matching
    ``SPYSHOOT_`` variable is consulted. A one-shot ``DeprecationWarning``
    is emitted the first time each legacy variable is used.
    """
    value = os.environ.get(name)
    if value is not None:
        return value
    legacy = _legacy_name(name)
    if legacy is None:
        return default
    legacy_value = os.environ.get(legacy)
    if legacy_value is None:
        return default
    if legacy not in _warned:
        _warned.add(legacy)
        warnings.warn(
            f"{legacy} is deprecated; use {name} instead. "
            "The legacy name will be removed in a future release.",
            DeprecationWarning,
            stacklevel=2,
        )
    return legacy_value


def reset_warnings() -> None:
    """Clear the once-per-process warning cache (test hook)."""
    _warned.clear()

