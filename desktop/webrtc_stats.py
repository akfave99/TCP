"""Review selected ICE pairs from a user-supplied local browser diagnostic."""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import json
from pathlib import Path

MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_PAIRS = 20
CANDIDATE_NAMES = {
    'host': 'host (endpoint interface)',
    'srflx': 'server-reflexive (address learned from a NAT discovery server)',
    'prflx': 'peer-reflexive (address learned during connectivity checks)',
    'relay': 'relay (TURN)',
}


class DiagnosticError(ValueError):
    """A diagnostic that TCP cannot interpret safely."""


@dataclass(frozen=True)
class SelectedPair:
    local: str | None
    remote: str | None
    rtt_seconds: float | None


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _key(value):
    return value if isinstance(value, str) else ''


def _number(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value < 86400:
        return float(value)
    return None


def _candidate(value):
    return value if isinstance(value, str) and value in CANDIDATE_NAMES else None


def _snapshot_pairs(report):
    values = report if isinstance(report, list) else report.values()
    records = {row['id']: row for row in values
               if isinstance(row, dict) and isinstance(row.get('id'), str) and row['id']}
    for row in records.values():
        if row.get('type') != 'transport':
            continue
        pair = records.get(_key(row.get('selectedCandidatePairId')), {})
        if pair.get('type') != 'candidate-pair':
            continue
        local = records.get(_key(pair.get('localCandidateId')), {})
        remote = records.get(_key(pair.get('remoteCandidateId')), {})
        yield SelectedPair(
            _candidate(local.get('candidateType')) if local.get('type') == 'local-candidate' else None,
            _candidate(remote.get('candidateType')) if remote.get('type') == 'remote-candidate' else None,
            _number(pair.get('currentRoundTripTime')),
        )


def _last_value(series, name, expected_type):
    field = _mapping(series.get(name))
    if field.get('statsType') != expected_type:
        return None
    values = field.get('values')
    if isinstance(values, str):  # Chromium serializes each history array as JSON text.
        try:
            values = json.loads(values)
        except (ValueError, RecursionError):
            return None
    return values[-1] if isinstance(values, list) and values else None


def _chromium_pairs(peer_connections):
    suffix = '-selectedCandidatePairId'
    for connection in peer_connections.values():
        series = _mapping(_mapping(connection).get('stats'))
        for name in series:
            if not name.endswith(suffix):
                continue
            pair = _key(_last_value(series, name, 'transport'))
            if not pair:
                continue
            local = _key(_last_value(series, pair + '-localCandidateId', 'candidate-pair'))
            remote = _key(_last_value(series, pair + '-remoteCandidateId', 'candidate-pair'))
            yield SelectedPair(
                _candidate(_last_value(series, local + '-candidateType', 'local-candidate')) if local else None,
                _candidate(_last_value(series, remote + '-candidateType', 'remote-candidate')) if remote else None,
                _number(_last_value(series, pair + '-currentRoundTripTime', 'candidate-pair')),
            )


def describe_webrtc_report(report) -> str:
    if not isinstance(report, (list, dict)):
        raise DiagnosticError('Choose a Chromium WebRTC internals dump or a WebRTC stats snapshot.')
    if isinstance(report, dict) and isinstance(report.get('PeerConnections'), dict):
        format_label = 'Browser diagnostic · Last recorded selections per transport'
        pairs = _chromium_pairs(report['PeerConnections'])
    else:
        format_label = 'WebRTC stats snapshot · Selected transports'
        pairs = _snapshot_pairs(report)
    lines = [format_label]
    for number, pair in enumerate(pairs, 1):
        if number > MAX_PAIRS:
            lines.append(f'Limited to the first {MAX_PAIRS} selected transports.')
            break
        lines.append(f'\nTransport {number}\n'
                     f'Local candidate: {CANDIDATE_NAMES.get(pair.local, "unknown")}\n'
                     f'Remote candidate: {CANDIDATE_NAMES.get(pair.remote, "unknown")}')
        if 'relay' in (pair.local, pair.remote):
            lines.append('A TURN relay was selected for this transport.')
        elif pair.local and pair.remote:
            lines.append('The selected pair has no TURN relay candidate.')
        if pair.rtt_seconds is not None:
            lines.append(f'ICE connectivity-check round-trip time: {pair.rtt_seconds * 1000:.1f} ms.')
    if len(lines) == 1:
        lines.append('No selected ICE pair could be read. Available candidates alone do not establish the path used.')
    lines.append('\nThe remote candidate is the far endpoint of this browser transport. '
                 'It may belong to a call service. The other person’s VPN status is unknown.')
    return '\n'.join(lines)


def read_webrtc_report(path: Path) -> str:
    with path.open('rb') as stream:
        stream.seek(0, 2)
        if stream.tell() > MAX_REPORT_BYTES:
            raise DiagnosticError('The diagnostic exceeds the 16 MiB limit.')
        stream.seek(0)
        compressed = stream.read(2) == b'\x1f\x8b'
        stream.seek(0)
        if compressed:
            with gzip.GzipFile(fileobj=stream) as decoded:
                data = decoded.read(MAX_REPORT_BYTES + 1)
        else:
            data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise DiagnosticError('The unpacked diagnostic exceeds the 16 MiB limit.')
    return describe_webrtc_report(json.loads(data.decode('utf-8-sig')))
