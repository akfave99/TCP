"""Source-labelled, bounded explanations of locally collected evidence.

Little Snitch rows are interval statistics, not per-packet process records.
An endpoint-and-time match is therefore only a possible association. Micro
Snitch device activity is never assigned to a process by this module. Packet
process names and IDs are reported only when present in capture metadata.
No input or result is persisted by this module.
"""
from __future__ import annotations

import bisect
from collections import Counter, defaultdict, deque
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import io
import ipaddress
from pathlib import Path

ASSOCIATION_WINDOW_SECONDS = 300
MIC_LOG_BYTES = 8 * 1024 * 1024
SNITCH_ROW_LIMIT = 10_000
DISPLAY_LIMIT = 20


@dataclass(frozen=True, slots=True)
class SnitchEvent:
    timestamp: float
    line: int
    direction: str
    address: str
    hostname: str
    protocol: int | None
    port: int | None
    connects: int | None
    denies: int | None
    bytes_in: int | None
    bytes_out: int | None
    executable: str
    parent: str


@dataclass(frozen=True, slots=True)
class MicroEvent:
    timestamp: float
    original_time: str
    description: str


def _number(value: object, maximum: int = 2**63 - 1) -> int | None:
    try:
        n = int(str(value))
        return n if 0 <= n <= maximum else None
    except (ValueError, TypeError):
        return None


def _clean(value: object, limit: int = 250) -> str:
    return ''.join(c if c.isprintable() else ' ' for c in str(value or ''))[:limit].strip()


def _parse_datetime(value: str) -> datetime | None:
    """Parse known ISO and Micro Snitch local formats without guessing dates."""
    value = value.strip().replace('\u202f', ' ').replace('\xa0', ' ')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        parsed = None
        for pattern in (
            '%b %d, %Y at %I:%M:%S %p', '%B %d, %Y at %I:%M:%S %p',
            '%b %d, %Y at %H:%M:%S', '%d %b %Y at %H:%M:%S',
            '%d %B %Y at %H:%M:%S',
        ):
            try:
                parsed = datetime.strptime(value, pattern)
                break
            except ValueError:
                pass
    return parsed


def _epoch(value: str) -> float | None:
    parsed = _parse_datetime(value)
    if parsed is None:
        return None
    try:
        # A timestamp without an offset is interpreted in this Mac's local zone.
        return parsed.timestamp()
    except (OverflowError, OSError, ValueError):
        return None


def parse_micro_event(line: str) -> MicroEvent | None:
    date, separator, description = line.partition(': ')
    timestamp = _epoch(date) if separator else None
    if timestamp is None:
        return None
    return MicroEvent(timestamp, _clean(date), _clean(description, 500))


def _utc(timestamp: float) -> str:
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec='seconds')
    except (OverflowError, OSError, ValueError):
        return 'unavailable'


def _address(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def parse_snitch_csv(text: str, start: float, end: float):
    """Return selected Little Snitch interval rows and parsing diagnostics."""
    reader = csv.DictReader(io.StringIO(text.lstrip('\ufeff')))
    required = {'date', 'direction', 'ipAddress', 'protocol', 'port', 'connectingExecutable'}
    if not required.issubset(set(reader.fieldnames or ())):
        raise ValueError('Little Snitch output is not the expected traffic CSV')
    events: deque[SnitchEvent] = deque(maxlen=SNITCH_ROW_LIMIT)
    selected = invalid = 0
    for row in reader:
        timestamp = _epoch(row.get('date') or '')
        if timestamp is None:
            invalid += 1
            continue
        if not start <= timestamp <= end:
            continue
        selected += 1
        events.append(SnitchEvent(
            timestamp, reader.line_num, _clean(row.get('direction'), 12).lower(),
            _clean(row.get('ipAddress'), 100), _clean(row.get('remoteHostname')),
            _number(row.get('protocol'), 255), _number(row.get('port'), 65535),
            _number(row.get('connectCount')), _number(row.get('denyCount')),
            _number(row.get('byteCountIn')), _number(row.get('byteCountOut')),
            _clean(row.get('connectingExecutable')), _clean(row.get('parentAppExecutable')),
        ))
    return sorted(events, key=lambda event: event.timestamp, reverse=True), selected, invalid


def read_micro_log(path: Path, start: float, end: float):
    """Read a bounded tail of Micro Snitch's activity log, never writing it."""
    with path.open('rb') as stream:
        stream.seek(0, 2)
        size = stream.tell()
        truncated = size > MIC_LOG_BYTES
        stream.seek(max(0, size - MIC_LOG_BYTES))
        if truncated:
            stream.readline(MIC_LOG_BYTES)  # Discard the partial first line, bounded.
        content = stream.read(MIC_LOG_BYTES).decode('utf-8-sig', 'replace')
    events: list[MicroEvent] = []
    invalid = 0
    # Converting a local time to an epoch can be expensive on macOS. First
    # discard clearly unrelated local dates, with a two-day margin around the
    # requested period to tolerate offsets and clock changes.
    try:
        local_start = datetime.fromtimestamp(start - 2 * 86400)
        local_end = datetime.fromtimestamp(end + 2 * 86400)
    except (OSError, ValueError, OverflowError):
        local_start, local_end = datetime.min, datetime.max
    for line in content.splitlines():
        if not line.strip():
            continue
        date, sep, description = line.partition(': ')
        parsed = _parse_datetime(date) if sep else None
        if parsed is None:
            invalid += 1
            continue
        if parsed.tzinfo is None and not local_start <= parsed <= local_end:
            continue
        try:
            timestamp = parsed.timestamp()
        except (OverflowError, OSError, ValueError):
            invalid += 1
            continue
        if start <= timestamp <= end:
            events.append(MicroEvent(timestamp, _clean(date), _clean(description, 500)))
    events.sort(key=lambda event: event.timestamp, reverse=True)
    return events, invalid, truncated


def _packet_index(packets):
    """Index both packet endpoints; a direction match is not assumed."""
    index = defaultdict(list)
    for number, packet in enumerate(packets):
        if packet.protocol not in (6, 17):
            continue
        endpoints = {(packet.source, packet.source_port), (packet.destination, packet.destination_port)}
        for raw_address, port in endpoints:
            address = _address(raw_address)
            if address is not None and port is not None:
                index[(address, port, packet.protocol)].append((packet.timestamp, number))
    for entries in index.values():
        entries.sort()
    return index


def _matching_packets(event: SnitchEvent, index, packets):
    """Match outgoing remote IP, remote port, protocol, and nearby time only."""
    if event.direction != 'out':
        return []  # Little Snitch's incoming port describes the local port.
    address = _address(event.address)
    if address is None or event.port is None or event.protocol not in (6, 17):
        return []
    items = index.get((address, event.port, event.protocol), ())
    lo = bisect.bisect_left(items, (event.timestamp - ASSOCIATION_WINDOW_SECONDS, -1))
    hi = bisect.bisect_right(items, (event.timestamp + ASSOCIATION_WINDOW_SECONDS, len(packets)))
    return [packets[number] for _, number in items[lo:hi]]


def _packet_process(packet) -> str:
    primary = _clean(packet.process_name, 100)
    effective = _clean(packet.effective_name, 100)
    parts = []
    if primary or packet.process_id is not None:
        parts.append(f"process {primary or 'name unavailable'} (PID {packet.process_id if packet.process_id is not None else 'unavailable'})")
    if effective or packet.effective_id is not None:
        parts.append(f"effective process {effective or 'name unavailable'} (PID {packet.effective_id if packet.effective_id is not None else 'unavailable'})")
    return '; '.join(parts)


def build_explanation(*, start: float, end: float, capture_label: str,
                      capture_status: str, packets, packet_overflow: int,
                      snitch_csv: str | None, snitch_status: str,
                      micro_path: Path) -> str:
    """Build a deterministic report with source, scope, and uncertainty."""
    packets = tuple(packet for packet in packets if start <= packet.timestamp <= end)
    lines = [
        "EXPLAIN WHAT'S HAPPENING",
        f"Time period (UTC): {_utc(start)} to {_utc(end)}",
        f"Wireshark source: {_clean(capture_label, 1000)}",
        f"Capture status: {_clean(capture_status, 1000)}",
        f"Retained timestamped packet records in this period: {len(packets):,}.",
    ]
    if packet_overflow:
        lines.append(f"The packet buffer discarded {packet_overflow:,} older records; results may be incomplete.")

    lines.extend(['', 'WIRESHARK — observed packet metadata'])
    packet_groups = Counter(
        (packet.source, packet.source_port, packet.destination, packet.destination_port, packet.protocol)
        for packet in packets if packet.source or packet.destination
    )
    if packet_groups:
        for (source, source_port, destination, destination_port, protocol), count in packet_groups.most_common(10):
            label = {6: 'TCP', 17: 'UDP'}.get(protocol, 'transport unavailable')
            src_port = str(source_port) if source_port is not None else '?'
            dst_port = str(destination_port) if destination_port is not None else '?'
            lines.append(f'  [{source or "unknown"}]:{src_port} → [{destination or "unknown"}]:{dst_port} / {label}: {count:,} retained frame(s).')
        lines.append('  These are packet address pairs, not unique connections; the direction relative to this Mac is not inferred.')
    else:
        lines.append('  No timestamped IP packet records are available for this period. This does not prove that no traffic occurred.')

    try:
        mic, invalid_mic, truncated = read_micro_log(
            micro_path, start - ASSOCIATION_WINDOW_SECONDS, end + ASSOCIATION_WINDOW_SECONDS)
        lines.extend(['', f'MICRO SNITCH — {micro_path}'])
        in_period = [event for event in mic if start <= event.timestamp <= end]
        if in_period:
            for event in in_period[:DISPLAY_LIMIT]:
                lines.append(f'  {event.original_time} (local): {event.description}')
            if len(in_period) > DISPLAY_LIMIT:
                lines.append(f'  {len(in_period) - DISPLAY_LIMIT:,} more records in this period are not displayed.')
        else:
            lines.append('  No parseable activity-log entries found in this period. This does not prove the devices were inactive.')
        if truncated:
            lines.append('  Only the last 8 MiB of this log were scanned; earlier records may be missing.')
        if invalid_mic:
            lines.append(f'  {invalid_mic:,} log lines had unrecognized timestamps and could not be placed in the period.')
        lines.append('  Micro Snitch activity is not assigned to a process by this report. Local timestamps can be ambiguous around clock changes.')
    except (OSError, ValueError) as exc:
        mic = []
        lines.extend(['', f'MICRO SNITCH — unavailable: {_clean(exc)}'])

    lines.extend(['', 'LITTLE SNITCH — connection statistics'])
    rows = []
    if snitch_csv is None:
        lines.append('  Unavailable: ' + _clean(snitch_status, 500))
    else:
        try:
            rows, selected, invalid = parse_snitch_csv(snitch_csv, start, end)
            lines.append(f'  {selected:,} CSV interval rows started in the selected period. Each row is statistics for an interval, not an individual packet.')
            if selected > SNITCH_ROW_LIMIT:
                lines.append(f'  Only the last {SNITCH_ROW_LIMIT:,} selected CSV rows were retained.')
            if invalid:
                lines.append(f'  {invalid:,} CSV rows with invalid timestamps could not be placed in the period.')
            if not rows:
                lines.append('  No parseable rows started in the selected period; this does not prove no traffic occurred.')
        except (ValueError, csv.Error) as exc:
            lines.append('  Could not interpret Little Snitch output: ' + _clean(exc))

    index = _packet_index(packets)
    if rows:
        for event in rows[:DISPLAY_LIMIT]:
            protocol = {6: 'TCP', 17: 'UDP'}.get(event.protocol, str(event.protocol) if event.protocol is not None else 'unknown')
            port = str(event.port) if event.port is not None else 'unknown'
            executable = event.executable or 'process not supplied'
            parent = f'; responsible app reported by Little Snitch: {event.parent}' if event.parent else ''
            connects = str(event.connects) if event.connects is not None else 'unknown'
            denies = str(event.denies) if event.denies is not None else 'unknown'
            received = str(event.bytes_in) if event.bytes_in is not None else 'unknown'
            sent = str(event.bytes_out) if event.bytes_out is not None else 'unknown'
            lines.append(f'  {_utc(event.timestamp)} • {executable}{parent}')
            lines.append(f'    Little Snitch CSV line {event.line}: {event.direction or "unknown direction"} {event.address or "unknown address"}:{port} / {protocol}; connection count {connects}; denied count {denies}.')
            lines.append(f'    Interval bytes reported by Little Snitch: {received} received; {sent} sent.')
            if event.hostname:
                lines.append(f'    DNS-associated hostname reported by Little Snitch: {event.hostname}.')
            matches = _matching_packets(event, index, packets)
            if matches:
                lines.append(f'    Possible Wireshark association: {len(matches):,} retained frame(s) have the same IP, port and transport within ±{ASSOCIATION_WINDOW_SECONDS // 60} minutes of the interval start. This does not establish that they are the same connection.')
                examples = ', '.join(
                    f"frame {packet.frame_number if packet.frame_number is not None else 'number unavailable'} at {_utc(packet.timestamp)}"
                    for packet in matches[:3]
                )
                lines.append('    Example capture records: ' + examples + '.')
                names = Counter(_packet_process(packet) for packet in matches if _packet_process(packet))
                for name, count in names.most_common(3):
                    lines.append(f'    Capture metadata reports {name} on {count:,} of those retained frames; this is not proof of microphone use.')
            nearby = [m for m in mic if abs(m.timestamp - event.timestamp) <= ASSOCIATION_WINDOW_SECONDS and 'became active' in m.description.lower()]
            if nearby:
                lines.append(f'    Nearby Micro Snitch activity: {nearby[0].original_time} (local), {nearby[0].description}. Timing alone does not establish which process used the device or what it transmitted.')
        if len(rows) > DISPLAY_LIMIT:
            lines.append(f'  {len(rows) - DISPLAY_LIMIT:,} retained interval rows are not displayed.')

    lines.extend(['', 'PROCESS INFORMATION IN THE CAPTURE'])
    process_counts = Counter(_packet_process(packet) for packet in packets if _packet_process(packet))
    if process_counts:
        for process, count in process_counts.most_common(10):
            sample = next(packet for packet in packets if _packet_process(packet) == process)
            frame = sample.frame_number if sample.frame_number is not None else 'number unavailable'
            lines.append(f'  {process}: {count:,} retained frame(s). Example: frame {frame} at {_utc(sample.timestamp)}. Source: capture metadata.')
        lines.append('  These names and IDs come from the capture, can refer to a helper, and do not identify who used a microphone or camera.')
    else:
        lines.append('  No process metadata was present in the retained packet records. Little Snitch may still identify processes in its own rows above.')

    lines.extend([
        '', 'WHAT THIS DOES AND DOES NOT ESTABLISH',
        '  Little Snitch rows are the vendor’s reported connection statistics; process names belong to that source. Packet matches are possible associations, not proof of process ownership or cause.',
        '  A nearby camera or microphone event does not establish that a particular app used the device or transmitted audio or video. Denied connection attempts are not established as transmitted packets.',
        '  Encrypted traffic may not reveal its content. Missing records, capture permissions, interface selection, dropped packets, time zones and retention limits can make the evidence incomplete. A missing match is not proof of absence or safety.',
        '  The report is made from local records and retained packet metadata; it is not a finding that activity is malicious.',
    ])
    return '\n'.join(lines)
