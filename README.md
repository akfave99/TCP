# TCP (TransparentCommunicationGadget)

This repository contains source only. On macOS, run `uv sync --frozen --group desktop --python 3.12` and then `.venv/bin/python desktop/TCP.py`. TCP uses its own data directory, service labels and Keychain namespace. Earlier records are not migrated. Historical build notes describe previous candidates. No installer or Homebrew release accompanies this source preview. Maintainers signing an App Store build must supply TCP_APPLE_TEAM_ID.

<img src="assets/public/tcp-icon-128.png" alt="TCP radar icon" width="128" height="128">

> **Source preview:** The source is available for review. A public desktop
> binary and Homebrew release are still being prepared; see the
> [publication checklist](docs/PUBLICATION_CHECKLIST.md) for remaining work.

TCP is a macOS process-monitoring agent intended for local use. It ingests
Activity Monitor / `ps`-style snapshots, self-samples the process table
on a schedule, builds per-process baselines, flags anomalies via simple
rules plus z-score statistics, and lets you ask natural-language
questions about your own data through a local LLM. Its data can include sensitive
process and network information; see [Privacy and data handling](PRIVACY.md).

The desktop app includes **Explain what's happening**, which combines Little
Snitch statistics, Micro Snitch's activity log, and live or saved Wireshark
packet metadata. It identifies the evidence source and distinguishes possible
time/endpoint associations from process information recorded in a capture. See
[the desktop guide](desktop/README.md) for permissions, collection limits, and
how to interpret the results.

Little Snitch, Micro Snitch, and Wireshark are separate third-party
products and may need to be installed and configured independently. TCP
is not affiliated with or endorsed by their makers. Network observations and
anomaly findings are investigative leads, not proof of intent or wrongdoing.

The [Homebrew cask](homebrew-tap/Casks/tcp.rb) is prepared for a versioned
GitHub release and a separate tap. The planned release and tap are not public
yet, so the URL will work only after they are published. This build targets
Apple Silicon and macOS 26 or later.

TCP's original code is available under the [MIT License](LICENSE).
Third-party software is subject to its own terms; see the
[third-party inventory](THIRD_PARTY_NOTICES.md).

## Software requirements and privacy

The packaged app requires an Apple Silicon Mac running macOS 26 or later.
The following integrations need separate software and may require their own
permissions or licenses:

- **Wireshark/TShark:** needed for live traffic and saved capture analysis;
  live capture also requires access to the capture devices.
- **Little Snitch:** optional, for its traffic evidence. Live access requires
  the vendor's Terminal access setting and may request administrator approval.
- **Micro Snitch:** optional, for its camera and microphone activity log.
- **Ollama:** optional, for local language-model questions.

TCP processes monitoring data locally and does not automatically upload
captures, logs, or findings to GitHub. Homebrew and GitHub may receive ordinary
connection information when software is downloaded. Local files, exports, and
backups can still contain sensitive information. Screen sharing or computer-use
assistants can expose what is visible in the window; review anything before
sharing it. TCP is not a malware scanner. See [PRIVACY.md](PRIVACY.md) and the
[desktop guide](desktop/README.md) for details.

## Quick start

```sh
# 1. Install dependencies into a uv-managed venv.
uv sync

# 2. Bootstrap ~/.tcp (0700 dirs, 0600 files) and write a default
#    config.
uv run tcp status

# 3. (Optional) Seed history from an existing Activity Monitor export.
uv run tcp ingest /path/to/snapshot.rtf

# 4. Take a self-sample of the current process table.
uv run tcp sample

# 5. After a handful of samples, build the per-process baseline tables.
uv run tcp baseline build

# 6. Run anomaly detection on the latest snapshot and append findings to
#    ~/.tcp/logs/alerts.jsonl.
uv run tcp analyze --log

# 7. Install the launchd LaunchAgent so TCP samples on a schedule.
#    (Uninstall via `tcp watch uninstall`.)
uv run tcp watch install

# 8. (Optional) Ask the local LLM about your own data. Requires Ollama
#    running locally with the configured model pulled.
uv run tcp ask "Which processes are using the most memory right now?"
```

## Detection Rules

`tcp analyze` runs a small set of rules against the most recent
snapshot. Findings are written to the `anomalies` table, the alert log,
and (when enabled) the incident xlsx. Each rule is unit-tested in
`tests/test_detect.py`.

| Rule | Severity | Triggered when |
| --- | --- | --- |
| `NEW_PROCESS` | info | A `process_name` is observed for the first time on a given source. |
| `ZSCORE_MEM` | warn at \|z\| ≥ 3, alert at \|z\| > 5 | Current `mem_mb` deviates from the per-process baseline by ≥ the z-score threshold (`[detect].z_threshold`, default 3.0). Requires `[detect].min_baseline_samples` (default 5) prior samples. |
| `ZSCORE_CPU` | warn at \|z\| ≥ 3, alert at \|z\| > 5 | Same as `ZSCORE_MEM` but on `cpu_pct`. |
| `THREAD_EXPLOSION` | warn | Current `threads` exceed `baseline.p95 * [detect].thread_p95_multiplier` (default 3.0). |
| `UNKNOWN_USER` | info / alert | See the layered classifier below. Sandbox identities are ignored. |

The `UNKNOWN_USER` rule is layered (rule version 2):

1. **Ignored, no finding emitted** — macOS sandbox identities (user
   names starting with `_` such as `_locationd`, `_securityagent`), the
   always-ignored set `{daemon, nobody}`, and any user matching a glob
   in `[detect].unknown_user_ignore_users` (default `["_*"]`).
2. **info** — a real user that exists in `/etc/passwd`, does not start
   with `_`, and has not been seen before for this process name. Logged
   to xlsx / JSONL; never notifies.
3. **alert** — real privilege-escalation patterns. A process whose
   historical user-set was only a non-root user now appears as `root`
   AND the executable path is NOT under `/System/`, `/usr/libexec/`,
   `/usr/sbin/`, `/usr/bin/`, `/sbin/`, or `/Library/Apple/`; OR the
   user is not in `/etc/passwd` at all (phantom UID).

Relevant `[detect]` config keys (defaults shown):

```toml
[detect]
z_threshold = 3.0
min_baseline_samples = 5
thread_p95_multiplier = 3.0
unknown_user_ignore_users = ["_*"]
```

### Changelog

The `Changelog` sheet in `incidents.xlsx` mirrors this list — bump the
`Detection rules version` banner on the `Incidents` sheet and prepend a
new row whenever rule semantics change in a user-visible way.

- **v2 (2026-05-30)** — UNKNOWN_USER rule refined: ignore macOS sandbox
  identities (`_`-prefixed users), distinguish info-level new-real-user
  from alert-level root escalation on non-system paths. *Impact:*
  eliminates ~30 false positives/month from macOS service daemons; real
  privilege escalations now fire alert-severity notifications.

  The numerical impact above is a historical project note. The repository does
  not include the measurements needed to verify that estimate.

## Subcommands

| Command | Purpose |
| --- | --- |
| `tcp status` | Initialize the data layout and print config + permissions. |
| `tcp ingest <rtf>` | Ingest an Activity Monitor RTF snapshot. |
| `tcp sample` | Capture a `psutil` snapshot of the current process table. |
| `tcp baseline build` | (Re)compute per-process baselines. |
| `tcp analyze` | Run rule + z-score detection on a snapshot. |
| `tcp alerts replay` | Re-emit stored anomalies through the alert sinks. |
| `tcp watch {install,uninstall,status,run}` | Manage the launchd job. |
| `tcp ask "..."` | Query the local LLM about your TCP data. |
| `tcp doctor [--json]` | Run all privacy + LLM health checks. |

## Privacy and data handling

The app is designed for local processing. Its optional Ollama client checks that
the configured endpoint is loopback and does not fall back to a cloud model.
Some output paths and prompts are redacted, but this is not a guarantee that
all sensitive information has been removed. The test suite checks selected
privacy properties; a continuous-integration service has not been configured
in this working copy.

Database encryption is optional and requires explicit activation. The original
plaintext database is preserved, and logs, snapshots, spreadsheets, and exported
captures are outside that database encryption. See [PRIVACY.md](PRIVACY.md) and
the [desktop guide](desktop/README.md#encryption) before collecting or sharing
data.

## Verifying the install

```sh
# Run the full local test suite.
uv run pytest -q

# Run the end-to-end smoke with a synthetic input and temporary data directory.
make smoke
```

The smoke test samples the current process table into its temporary data
directory. Review test output before sharing it.

## Uninstall

```sh
# Stop the scheduled job; this preserves collected data.
uv run tcp watch uninstall
```

Data remains under `~/.tcp`. Back it up and review its contents before
choosing whether to delete it. Deletion is permanent unless a backup exists.

## Troubleshooting

- `tcp doctor` (or `tcp doctor --json`) reports the status of
  every privacy and LLM health check. Non-zero exit indicates a
  configuration or environment problem.
- Logs live under `~/.tcp/logs/`:
  - `alerts.jsonl` — one JSON record per emitted anomaly.
  - `launchd.out` / `launchd.err` — stdout/stderr from scheduled runs.
- The configuration file is `~/.tcp/config.toml`. Editing it
  preserves user values; missing sections are migrated in on next run.
- To seed `tcp ask`, install Ollama separately, run `ollama serve`,
  then `ollama pull <model-name>` matching `[llm].model` in the config.
