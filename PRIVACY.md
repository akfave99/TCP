# Privacy and data handling

TCP is designed to analyze data on the user's Mac. Use it only on systems
and data you are authorized to monitor. This document describes the current
project; it is not a promise about third-party products, the operating system,
backups, or future versions.

## Information the app can handle

Depending on which features you use, TCP can access process names, user
names, executable paths, resource statistics, alert and anomaly history, network
addresses and ports, capture timestamps, and camera or microphone activity
records. This information can identify people or reveal sensitive activity.
Little Snitch traffic data can also be read when that integration is used and
access is available. See the
[desktop guide](desktop/README.md#evidence-sources) for the sources, privileges,
limits, and differences between them.

The live Wireshark integration starts TShark after the app's integrity check
passes and retains a bounded buffer of packet **metadata** in memory. It can be
paused, and quitting the app stops it. Saved captures are read when selected.
The explanation feature does not itself save packet payloads or the generated
explanation. Other helpers can write correlation summaries to the local log.
The original capture files and the separate vendors' logs remain outside
TCP's control.

## Storage and encryption

TCP stores data under `~/.tcp` by default, including a database,
snapshots, and logs. Reports or exports may exist elsewhere. Data can remain on
disk and in backups after the app exits or is uninstalled; review it before
sharing or deleting it.

Database encryption is **opt-in**. Activation creates a SQLCipher-encrypted
database and stores its key in macOS Keychain, while preserving the prior
plaintext database. Logs, snapshots, spreadsheets, exports, third-party logs,
and backups are not made encrypted by this feature. Losing the Keychain key can
make the encrypted database unreadable. See the
[encryption guide](desktop/README.md#encryption) before activation or deletion.

## Local model and disclosure

TCP does not automatically upload monitoring data, captures, findings,
or logs to GitHub. Homebrew and GitHub may receive ordinary connection
information when you download the app, and any issue or file you choose to
publish can disclose its contents. Other apps and backup services have their
own behavior and settings. Screen sharing, screenshots, and computer-use
assistants can expose information displayed in the app window.

The optional Ollama client checks that its configured endpoint is loopback and
does not fall back to a cloud model. Prompt and alert handling redacts certain
home-directory paths and hostnames, but redaction is not a complete privacy
filter. The repository has tests for selected local-processing properties;
these do not establish the behavior of macOS, Ollama, TShark, other products,
or later changes. Installing dependencies, downloading a model, and using
GitHub or Homebrew are separate activities governed by their providers.

Do not include real captures, databases, credentials, personal identifiers, or
unredacted logs in public issues or contributions. Use synthetic examples and
review any diagnostic information before sharing it.

## Control and removal

Stop the scheduler with `tcp watch uninstall`, pause or quit the desktop
app to stop its live collection, and separately manage permissions and data
in the third-party products. Uninstalling the scheduler does not delete stored
data. Back up and inspect the data before deleting it; deletion may be permanent.
