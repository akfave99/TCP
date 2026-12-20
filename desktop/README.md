# TCP desktop (development)

This build targets Apple Silicon and macOS 26 or later. Check the exact release archive for signing and notarization status.

Closing the window leaves TCP running in the menu bar. Reopen the app
from Finder or choose **Open TCP** from its menu to restore the window.
Choose **Quit TCP** from that menu to stop the app and its live capture;
the unsaved live summary is cleared when the app quits.

## Call Watch and Connection Path

Open either window from TCP or its menu bar menu.

- **Call Watch** starts when you select **Start watching**. It flags a changed
  live capture interface, interruptions in live packet visibility, and new
  warning or alert records from the TCP sampler. With **Expect mic off**
  or **Expect camera off** selected, it also flags corresponding activations
  reported by Micro Snitch after the session started. **Keep on top** keeps
  the window visible beside a call. The window retains up to 150 lines in
  memory. Closing it stops watching. Participant and host changes are visible
  in the meeting app.
- **Connection Path** reads retained live traffic or the last analyzed saved
  capture. It distinguishes observed TURN ChannelData, successful TURN
  allocations, and STUN Binding messages. A relay can be reserved before
  media uses it. An optional exact process-name filter applies only when the
  capture contains process metadata. A local tunnel-style interface describes
  this Mac's capture path. The remote person's VPN status remains unknown.
- **Import WebRTC diagnostic** reads a local Chromium `chrome://webrtc-internals`
  dump (plain or gzip) or a JSON snapshot of WebRTC stats entries. Export
  Chromium's **webrtc-internals dump** while the call is active. When the report
  identifies a selected ICE pair, TCP labels each candidate type and
  shows the last recorded ICE round-trip time if available. The remote
  candidate can be the call provider's endpoint. The import keeps the summary
  in the window's memory and does not upload the diagnostic.

The design draws on [Sniffnet's focused traffic views](https://github.com/GyulyVGC/sniffnet#features),
[RTCStats' browser dump workflow](https://github.com/rtcstats/rtcstats), and the
[W3C selected ICE pair statistics](https://www.w3.org/TR/webrtc-stats/#dom-rtctransportstats-selectedcandidatepairid).
See [TURN](https://www.rfc-editor.org/rfc/rfc8656.html) for the difference
between allocating a relay and sending channel data.

### Compare meeting records

Start **Call Watch** before the call. Open **Meeting Records** and enter
expected participants and people you expect to have meeting controls, one email
address or display name per line. An email or UPN match checks the reported
address against your list. Display-name matches need review. With no participant
list, joins appear with the available identity and a notice.

Set the export's IANA timezone (for example `America/Chicago`) before importing
US-style CSV timestamps without an offset. Timestamps in repeated or nonexistent
local clock times require an explicit UTC offset. Select **Import meeting records…**
and then **Compare with Call Watch** after editing either expected list.

#### Zoom Meetings

1. In the Zoom web portal's meeting history report, open the meeting's participant
   count and export the English **Participants** CSV. Select **Export with meeting
   data** to include the meeting ID and leave **Show unique users** off to retain
   each visit. TCP imports joins and leaves from entries marked **No** in
   **In Waiting Room**. The report counts excluded waiting-room entries and rows
   with ambiguous waiting-room status. Minute-only timestamps are shown to the
   minute. Nearby flag offsets then cover the range within that reported minute.
   [Zoom participant report instructions](https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0073594)
2. To include a timed change to host or co-host, import an already saved
   `meeting.participant_role_changed` webhook as a JSON object or an array of
   webhook objects. The import uses its participant's `date_time`, `old_role`,
   and `new_role`. It also accepts `meeting.participant_joined` and
   `meeting.participant_left` webhooks. A join or leave can appear in both sources.
   A Zoom webhook subscription must have been active to collect these records.
   When only the attendance CSV is available, review the join and leave timeline.
   [Zoom Meetings webhooks](https://developers.zoom.us/docs/api/meetings/events/#meeting.participant_role_changed)

#### Microsoft Teams

1. Download the Teams **Attendance** CSV for one meeting, if your Teams role
   and meeting settings allow it. TCP reads joins and leaves from the
   English CSV and uses the detailed activity rows for rejoins when available.
2. You can also import a local Microsoft Graph attendance JSON response containing
   `attendanceRecords` or a collection containing `value` with
   `attendanceIntervals`. Include the relevant pages as local files when the
   response links to further pages. TCP does not follow those links.
3. Teams attendance roles describe the role in the export. The app flags
   unexpected people listed as organizers, co-organizers, or presenters in the
   attendance roles section. Teams keeps the original organizer role fixed.
   For a timed change of meeting controls, include a **Meeting event CSV**
   sourced from a record that shows the change. Use the header below and enter
   `role_changed` with the recorded previous and new roles. Use `attendee`,
   `presenter`, or `co-organizer` as applicable. The same format also accepts
   explicit `join` and `leave` records.

```csv
timestamp,event,name,email,meeting_id,previous_role,new_role
2026-12-18T14:30:00-06:00,role_changed,Example Person,person@example.com,example-meeting,attendee,presenter
```

The comparison shows the nearest retained Call Watch flags within two minutes
and labels events outside its current or last session. Capture and sampler flags
use the times Call Watch saw them. Micro Snitch flags use the times in its log.
A time match does not establish that a participant caused the local activity.
Choose records for the same meeting occurrence. Exports from recurring meetings
can share a meeting ID. TCP compares instance identifiers where available
and relies on your selection for files that lack them. Imported data and comparison
results stay in app memory on the Mac. The import requires no provider login.

Sources: [Teams attendance reports](https://support.microsoft.com/en-us/teams/meetings/manage-meeting-attendance-reports-in-microsoft-teams),
[Teams meeting roles](https://support.microsoft.com/en-gb/teams/meetings/roles-in-microsoft-teams-meetings),
and [Microsoft Graph attendance records](https://learn.microsoft.com/en-us/graph/api/resources/attendancerecord?view=graph-rest-1.0).

## Explain what's happening

Choose **Live Wireshark traffic** or **Saved Wireshark capture** at the top of the window and click **Explain what's happening**. Live mode reviews the previous hour using the current session's retained packet metadata. Saved mode uses the last analyzed capture, or asks you to select one, and reviews the capture's observed time range plus five minutes at each end. The saved-file reader examines at most the first 100,000 frames and reports its SHA-256 fingerprint. A file that changes during or after analysis is marked provisional.

The button requests Little Snitch's `log-traffic` CSV for the selected period; macOS may ask for administrator authorization, and Little Snitch's **Allow access via Terminal** setting must be enabled. **Skip Little Snitch** still produces an explanation using available Wireshark and Micro Snitch evidence. Micro Snitch is read from `~/Library/Logs/Micro Snitch.log`, scanning at most the last 8 MiB. Timestamp formats that cannot be understood are counted and excluded; timestamps without an offset are interpreted in the Mac's local time zone and can be ambiguous around clock changes. Micro Snitch activity is not attributed to a process by this report.

The report keeps sources separate. Little Snitch supplies interval-start times, process and responsible-app names, destinations, ports, protocols, and counts. For outgoing TCP/UDP rows only, the report compares the remote IP, remote port, transport, and a packet timestamp within **±5 minutes** of the Little Snitch interval start. This is a possible association, not a unique connection or causal attribution. Nearby Micro Snitch activation events are also time associations. Little Snitch's denied count does not mean a matching captured packet is the denied attempt. The report names a process from packet metadata only when TShark actually supplies it; PIDs can be reused and an associated helper may not be the responsible app.

Process fields are discovered from the installed TShark before use, so unsupported fields do not break collection. Compatible Apple pktap/pcapng captures can include process metadata; ordinary captures may not. Live capture continues to use the default network interface and does **not** enable privileged pktap capture automatically. The recent live packet buffer retains at most 100,000 records; older records may be omitted. The report shows source availability, capture diagnostics, truncation and timestamp limitations. No packet payloads, Little Snitch CSV, or explanation are persisted by this feature.

Method references: [Little Snitch traffic fields](https://developer.obdev.at/resources/documentation/littlesnitch7/admin-command-line), [Micro Snitch activity logging](https://www.obdev.at/products/microsnitch/index.html), and [Wireshark frame fields](https://www.wireshark.org/docs/dfref/f/frame.html).

## Evidence sources

- **TCP:** The findings table reads up to 500 anomalies from the chosen database. Refresh and filter are read-only.
- **Little Snitch:** “Live” asks macOS for administrator authorization to run the vendor's `log-traffic` command for the previous hour. Little Snitch's **Settings > Security > Allow access via Terminal** must be enabled; this setting gives powerful access and should be enabled only while needed. The data is passed to the helper through memory. A CSV exported by the same command can also be selected.
- **Wireshark:** Once the app's integrity is trusted, TCP automatically starts TShark on the current default-route interface. It retries a failed start and checks for interface changes every 30 seconds. The summary reports observed frame counts, source/destination IP pairs, protocol labels, frame bytes, UTC timestamps, and collection diagnostics. Pause and resume are available. TCP does not save packet payloads or a capture file. Capture sees only traffic visible on that interface while the app is running; a VPN, permission problems, dropped packets, or another interface can limit visibility. Capture can be stopped by pausing or quitting the app.
- **Saved captures:** Use **Analyze saved capture** to select a pcap/pcapng/cap file. The app reports its SHA-256 fingerprint, UTC time range, frame counts, and protocol and IP-pair summaries from at most the first 100,000 frames. An optional field counts exact IP addresses or exact TShark protocol labels in that analyzed portion and reports the matching timestamp range. Labels are exact display labels: for example, a TLS-labeled frame is not counted as a TCP-labeled frame. Hostnames are not resolved. A match is an observation, not proof of intent or process ownership; an absent match cannot rule out traffic outside the file, its capture scope, or the analyzed portion. A file whose size, modification time, device, or inode changes during analysis is marked provisional.
- **Micro Snitch:** The explanation reads the activity log as described above. The separate older helper reads macOS unified diagnostic logs and does not claim to access the complete camera or microphone history.

Packet frames are not unique connections. Some captures provide process metadata, but ordinary captures may not, and network activity alone does not establish intent. Live packet addresses and ports are held only in app memory, not written to the TCP database or correlation log. TShark itself requires access to the macOS capture devices; the app does not change those permissions. If capture fails, the status shows diagnostics and retries.

Little Snitch CSV correlations match interval-start timestamps and executable basenames to flagged process snapshots within a time window. Naive timestamps are interpreted in the Mac's local timezone; explicit offsets are honored. Evidence is an association, not proof of causation. Helpers normally use warning/alert findings from the previous 24 hours and append summaries to `logs/correlations.jsonl` when run.

## Encryption

**Activate encryption** creates a SQLCipher database, verifies its schema and typed per-table content hashes against a read snapshot, and marks it active for this version of the CLI, sampler, and helpers. It checks that both known TCP launchd jobs are unloaded and that no process has the plaintext database or its WAL files open. Stop all older TCP writers before starting: older versions do not honor the activation marker, and an independently started old writer can still write to the plaintext backup. The operation refuses to overwrite an existing destination and preserves the original plaintext database. If activation fails after creating the encrypted copy, the copy is left for review; it is not activated.

The user must explicitly approve activation in the app. The CLI equivalent is `tcp encrypt-activate`, which asks for confirmation. The random SQLCipher key is stored in macOS Keychain as `tcp.database`, with an atomic create-only operation. Keep your normal Keychain backups: a lost key makes the encrypted database unreadable. The database is encrypted; the retained original, snapshots, spreadsheets, logs and exported captures are not encrypted by this feature.

**Encrypt copy** offers a separate non-activating export; **Choose database** can open it. Do not delete the plaintext original until you have independently verified the migrated data and your backup.

## Notifications

With the bundled application running and macOS notification permission granted, new warning and alert records appended to `alerts.jsonl` generate grouped local notifications without a sound. Existing records at startup do not notify. Notifications stop when the app exits; a separately running sampler is needed to generate new findings.

## Development

From the project copy, run `uv sync --group desktop`, then `.venv/bin/python desktop/TCP.py`. Run `tools/build_release.sh` from a Git checkout to stage tracked build inputs and fetch checksum-verified dependency sources into a temporary directory. It uses an ad hoc signature by default. For a Developer ID build, set `TCP_SIGN_IDENTITY` and `TCP_SIGN_TEAM_ID` in your local environment. A Developer ID signature publicly identifies its signer. Review the exact archive and update the cask checksum after rebuilding. The app does not start or reconfigure launchd automatically.

Developer ID builds also require the patched Qt runtime. With CMake and Ninja
available, run `bash tools/build_patched_qt.sh <qtbase-source-archive> <new-output-directory>`
using the source archive from the [Qt review](../docs/QT_REVIEW.md). Set
`TCP_QT_BUILD_DIR` to the resulting `build/` directory.

## First use and trust

If the existing Keychain integrity hash belongs to an older build, protected actions are disabled. **Review update trust** verifies the bundle signature, the Developer ID team, and the source manifest, then asks before replacing that Keychain hash. Do not approve if you do not trust the signed build. The Homebrew cask installs a `tcp` CLI; after migration and trust review, `tcp watch install` can configure the scheduler. The bundled scheduler uses the app's silent notifications, so the app must be running for those notifications to appear. It does not install or unload launchd jobs automatically.
