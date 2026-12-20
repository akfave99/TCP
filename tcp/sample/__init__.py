"""Self-sampler subpackage for TCP.

Public surface kept small on purpose so the top-level CLI can simply do:

    from tcp.sample import sample
    cli.add_command(sample)
"""

from .psutil_sampler import (
    DEFAULT_DATA_DIR,
    SampleResult,
    collect_snapshot,
    run_sample,
    sample,
)

__all__ = [
    "DEFAULT_DATA_DIR",
    "SampleResult",
    "collect_snapshot",
    "run_sample",
    "sample",
]

