"""Bounded, source-labelled summaries of TShark packet metadata.

A packet is not a connection and a time match is not process attribution.
No payloads are requested or persisted by this module.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
import hashlib
import ipaddress
import math
import shutil
import subprocess

TSHARK_BUNDLE = Path('/Applications/Wireshark.app/Contents/MacOS/tshark')
FIELDS = ('frame.time_epoch', 'ip.src', 'ipv6.src', 'ip.dst', 'ipv6.dst', '_ws.col.Protocol', 'frame.len')
EXTRA_FIELDS = (
    'frame.number', 'ip.proto', 'ipv6.nxt', 'tcp.srcport', 'tcp.dstport', 'udp.srcport', 'udp.dstport',
    'frame.darwin.process_info.pid', 'frame.darwin.process_info.pname',
    'frame.darwin.process_info.epid', 'frame.darwin.process_info.epname',
    'frame.process.pid', 'frame.process.name',
    'stun.type', 'turnchannel.id',
)
KEY_LIMIT = 2048
FILE_PACKET_LIMIT = 100_000
EVENT_LIMIT = 100_000


def tshark_path() -> str | None:
    if TSHARK_BUNDLE.is_file():
        return str(TSHARK_BUNDLE)
    return shutil.which('tshark')


def default_interface() -> str:
    """Use the interface of the current default route, without changing it."""
    p = subprocess.run(['/sbin/route', '-n', 'get', 'default'], capture_output=True, text=True, timeout=3, check=False)
    if p.returncode:
        raise RuntimeError('Cannot determine the default network interface')
    for line in p.stdout.splitlines():
        key, sep, value = line.partition(':')
        if sep and key.strip() == 'interface' and value.strip():
            interface = value.strip()
            if not all(c.isalnum() or c in '._-' for c in interface):
                break
            return interface
    raise RuntimeError('No default network interface is available')


@lru_cache(maxsize=4)
def supported_fields(binary: str) -> tuple[str, ...]:
    """Ask this TShark which optional fields it can extract.

    Wireshark releases do not all recognize the same process fields. An
    unsupported field makes a capture fail, so include only advertised fields.
    """
    proc = subprocess.run([binary, '-G', 'fields'], capture_output=True, text=True,
                          timeout=15, check=False)
    if proc.returncode:
        raise RuntimeError('TShark field discovery failed: ' + proc.stderr.strip()[-300:])
    available = set()
    wanted = set(EXTRA_FIELDS)
    for line in proc.stdout.splitlines():
        parts = line.split('\t', 3)
        if len(parts) >= 3 and parts[0] == 'F' and parts[2] in wanted:
            available.add(parts[2])
    return FIELDS + tuple(name for name in EXTRA_FIELDS if name in available)


def field_args(fields: tuple[str, ...] = FIELDS) -> list[str]:
    out = ['-T', 'fields', '-E', 'occurrence=f']
    for name in fields:
        out.extend(['-e', name])
    return out


def live_args(interface: str, fields: tuple[str, ...] = FIELDS) -> list[str]:
    return ['-l', '-n', '-p', '-i', interface, *field_args(fields)]


def capture_args(path: Path, fields: tuple[str, ...] = FIELDS) -> list[str]:
    return ['-l', '-n', '-r', str(path), '-c', str(FILE_PACKET_LIMIT), *field_args(fields)]


@dataclass(frozen=True, slots=True)
class PacketEvent:
    timestamp: float
    source: str
    destination: str
    protocol: int | None
    source_port: int | None
    destination_port: int | None
    frame_number: int | None = None
    process_name: str = ''
    process_id: int | None = None
    effective_name: str = ''
    effective_id: int | None = None
    stun_type: int | None = None
    turn_channel: int | None = None


def _integer(value: str, maximum: int = 2**32 - 1, *, allow_hex: bool = False) -> int | None:
    try:
        base = 16 if allow_hex and value.lower().startswith('0x') else 10
        number = int(value, base)
        return number if 0 <= number <= maximum else None
    except (TypeError, ValueError):
        return None


def _time(value: float | None) -> str:
    if value is None:
        return 'unavailable'
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='seconds')
    except (OverflowError, OSError, ValueError):
        return 'unavailable'


@dataclass
class PacketSummary:
    query: str = ''
    fields: tuple[str, ...] = FIELDS
    query_matches: int = 0
    query_first: float | None = None
    query_last: float | None = None
    _query_ip: object = field(init=False, default=None, repr=False)
    frames: int = 0
    frame_bytes: int = 0
    missing_length: int = 0
    missing_timestamp: int = 0
    malformed: int = 0
    non_ip: int = 0
    first: float | None = None
    last: float | None = None
    protocols: Counter = field(default_factory=Counter)
    endpoints: Counter = field(default_factory=Counter)
    overflow_protocols: int = 0
    overflow_endpoints: int = 0
    events: deque[PacketEvent] = field(default_factory=lambda: deque(maxlen=EVENT_LIMIT))
    dropped_events: int = 0

    def __post_init__(self):
        try:
            self._query_ip = ipaddress.ip_address(self.query.strip())
        except ValueError:
            self._query_ip = None

    def add_line(self, line: str) -> None:
        fields = line.rstrip('\r\n').split('\t')
        if len(fields) != len(self.fields):
            self.malformed += 1
            return
        values = dict(zip(self.fields, fields))
        self.frames += 1
        timestamp = None
        try:
            timestamp = float(fields[0])
            if not math.isfinite(timestamp):
                raise ValueError
            self.first = timestamp if self.first is None else min(self.first, timestamp)
            self.last = timestamp if self.last is None else max(self.last, timestamp)
        except ValueError:
            timestamp = None
            self.missing_timestamp += 1
        try:
            length = int(fields[6])
            if length < 0:
                raise ValueError
            self.frame_bytes += length
        except ValueError:
            self.missing_length += 1
        protocol = fields[5] or '(unknown)'
        src, dst = fields[1] or fields[2], fields[3] or fields[4]
        if timestamp is not None:
            tcp_src = _integer(values.get('tcp.srcport', ''), 65535)
            tcp_dst = _integer(values.get('tcp.dstport', ''), 65535)
            udp_src = _integer(values.get('udp.srcport', ''), 65535)
            udp_dst = _integer(values.get('udp.dstport', ''), 65535)
            has_v4, has_v6 = bool(fields[1] or fields[3]), bool(fields[2] or fields[4])
            # The addresses and ports must describe the same outer IP layer.
            # Mixed IPv4/IPv6 encapsulation or IPv6 extensions are left
            # unmatched instead of joining an outer IP to an inner port.
            outer = (_integer(values.get('ip.proto', ''), 255) if has_v4 and not has_v6
                     else _integer(values.get('ipv6.nxt', ''), 255) if has_v6 and not has_v4
                     else None)
            if outer == 6 and tcp_src is not None and tcp_dst is not None:
                transport, source_port, destination_port = 6, tcp_src, tcp_dst
            elif outer == 17 and udp_src is not None and udp_dst is not None:
                transport, source_port, destination_port = 17, udp_src, udp_dst
            else:
                transport, source_port, destination_port = None, None, None
            process_name = values.get('frame.darwin.process_info.pname', '') or values.get('frame.process.name', '')
            process_id = _integer(values.get('frame.darwin.process_info.pid', '') or values.get('frame.process.pid', ''))
            event = PacketEvent(
                timestamp, src, dst, transport, source_port, destination_port,
                _integer(values.get('frame.number', '')), process_name[:256], process_id,
                values.get('frame.darwin.process_info.epname', '')[:256],
                _integer(values.get('frame.darwin.process_info.epid', '')),
                _integer(values.get('stun.type', ''), 65535, allow_hex=True),
                _integer(values.get('turnchannel.id', ''), 65535, allow_hex=True),
            )
            if len(self.events) == self.events.maxlen:
                self.dropped_events += 1
            self.events.append(event)
        needle = self.query.strip().casefold()
        matched = bool(needle and needle == protocol.casefold())
        if self._query_ip is not None:
            for endpoint in (src, dst):
                try:
                    matched = matched or ipaddress.ip_address(endpoint) == self._query_ip
                except ValueError:
                    pass
        if matched:
            self.query_matches += 1
            if timestamp is not None:
                self.query_first = timestamp if self.query_first is None else min(self.query_first, timestamp)
                self.query_last = timestamp if self.query_last is None else max(self.query_last, timestamp)
        if protocol in self.protocols or len(self.protocols) < KEY_LIMIT:
            self.protocols[protocol] += 1
        else:
            self.overflow_protocols += 1
        if not src or not dst:
            self.non_ip += 1
            return
        pair = (src, dst)
        if pair in self.endpoints or len(self.endpoints) < KEY_LIMIT:
            self.endpoints[pair] += 1
        else:
            self.overflow_endpoints += 1

    def render(self, source: str, *, file_capture: bool = False) -> str:
        limit = (f'File analysis is limited to the first {FILE_PACKET_LIMIT:,} frames; later frames may be absent.\n'
                 if file_capture else 'Counts cover this live session, not prior traffic.\n')
        lines = [source, limit.rstrip(),
                 f'Frames: {self.frames:,}; frame bytes: {self.frame_bytes:,}; '
                 f'non-IP frames: {self.non_ip:,}; malformed output lines: {self.malformed:,}; '
                 f'frames with missing lengths: {self.missing_length:,}; '
                 f'frames with missing timestamps: {self.missing_timestamp:,}',
                 f'Observed timestamp range (UTC): {_time(self.first)} to {_time(self.last)}',
                 'Protocols by frame count:']
        lines.extend(f'  {name}: {count:,}' for name, count in self.protocols.most_common(8))
        if not self.protocols:
            lines.append('  No frames observed yet.')
        if self.query.strip():
            lines.append(f'Exact IP-address or protocol-label match for “{self.query.strip()}”: {self.query_matches:,} frames in the analyzed portion.')
            lines.append(f'Matching frame timestamps (UTC): {_time(self.query_first)} to {_time(self.query_last)}')
            lines.append('Protocol labels are exact TShark display labels; for example, a TLS-labeled frame is not counted as a TCP-labeled frame. Hostnames are not resolved.')
        lines.append('Source → destination by frame count:')
        lines.extend(f'  {src} → {dst}: {count:,}' for (src, dst), count in self.endpoints.most_common(8))
        if not self.endpoints:
            lines.append('  No IP endpoints observed yet.')
        if self.overflow_protocols or self.overflow_endpoints:
            lines.append(f'Capacity limit: {self.overflow_protocols:,} protocol and {self.overflow_endpoints:,} endpoint observations not grouped; rankings may be incomplete.')
        lines.append('Frames are not unique connections. Direction relative to this Mac and intent are not determined. The process identity is available only when included in capture metadata. Absence from this capture does not prove absence of traffic.')
        return '\n'.join(lines)


def fingerprint(path: Path, should_cancel=None) -> tuple[str, tuple[int, int, int, int]]:
    """Hash the selected evidence and reject a file that changes during hashing."""
    before = path.stat()
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            if should_cancel and should_cancel():
                raise RuntimeError('Capture hashing canceled.')
            digest.update(block)
    after = path.stat()
    a = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    b = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if a != b:
        raise RuntimeError('Capture changed during hashing; results are provisional.')
    return digest.hexdigest(), b
