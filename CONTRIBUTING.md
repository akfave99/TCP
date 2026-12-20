# Contributing

Thank you for helping improve TCP. Start with a public issue for a
non-sensitive bug or proposed change. Report security vulnerabilities using
the private process in [SECURITY.md](SECURITY.md).

1. Use a separate branch or working copy, and keep changes focused.
2. Use synthetic data. Do not include real packet captures, process snapshots,
   credentials, private paths, third-party logs, or data about another person.
3. Run the relevant tests; `uv run pytest -q` runs the normal test suite and
   `make smoke` uses synthetic input and a temporary data directory. The smoke
   sampler reads the current process table. See
   [README.md](README.md#verifying-the-install).
4. Describe the behavior change, limitations, and tests in the pull request.
   Preserve evidence-source distinctions and do not present correlation as
   proof of process ownership or intent.
5. Contribute only material you have the rights to submit. TCP's own
   code uses the [MIT License](LICENSE); contributions are submitted under that
   license unless the maintainer agrees otherwise. Preserve third-party
   copyright notices and licenses, and identify any new external material.

The project does not currently require a separate contributor license
agreement. Maintainers should review substantive contributions and their
provenance before accepting them.
