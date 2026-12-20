from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import importlib
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'desktop'))
explanation = importlib.import_module('explanation')
traffic = importlib.import_module('traffic')


@pytest.fixture
def evidence(tmp_path):
    timestamp = datetime(2026, 5, 31, 12, 0, tzinfo=timezone.utc).timestamp()
    local = datetime.fromtimestamp(timestamp + 5).strftime('%b %d, %Y at %I:%M:%S %p')
    micro = tmp_path / 'Micro Snitch.log'
    micro.write_text(f'{local}: Audio Device became active: Test Microphone\n', encoding='utf-8')
    csv_text = (
        'date,direction,uid,ipAddress,remoteHostname,protocol,port,connectCount,denyCount,'
        'byteCountIn,byteCountOut,connectingExecutable,parentAppExecutable\n'
        '2026-05-31T12:00:00Z,out,501,203.0.113.5,example.test,6,443,1,1,5,7,'
        '/Applications/Example.app/Example,/Applications/Example.app\n'
    )
    packet = traffic.PacketEvent(timestamp + 20, '192.0.2.10', '203.0.113.5', 6,
                                 50000, 443, 7, 'Example Helper', 4321)
    return timestamp, micro, csv_text, packet


def report(evidence, *, packets=None, csv_text=None, micro=None):
    timestamp, default_micro, default_csv, default_packet = evidence
    return explanation.build_explanation(
        start=timestamp - 60, end=timestamp + 60,
        capture_label='saved fixture, SHA-256 fixture', capture_status='complete fixture',
        packets=packets if packets is not None else [default_packet], packet_overflow=0,
        snitch_csv=csv_text if csv_text is not None else default_csv,
        snitch_status='fixture', micro_path=micro if micro is not None else default_micro,
    )


def test_combines_sources_but_labels_associations_and_process_origin(evidence):
    result = report(evidence)
    assert 'Little Snitch CSV line 2' in result
    assert 'WIRESHARK — observed packet metadata' in result
    assert '[192.0.2.10]:50000 → [203.0.113.5]:443 / TCP: 1 retained frame' in result
    assert '/Applications/Example.app/Example' in result
    assert 'denied count 1' in result
    assert '5 received; 7 sent' in result
    assert 'Possible Wireshark association: 1 retained frame' in result
    assert 'frame 7 at' in result
    assert 'process Example Helper (PID 4321)' in result
    assert 'Audio Device became active: Test Microphone' in result
    assert 'Timing alone does not establish which process used the device' in result
    assert 'not establish that they are the same connection' in result
    assert 'Denied connection attempts are not established as transmitted packets' in result


@pytest.mark.parametrize('address,port,protocol', [
    ('203.0.113.9', 443, 6), ('203.0.113.5', 80, 6), ('203.0.113.5', 443, 17),
])
def test_nearby_packet_must_match_endpoint_and_transport(evidence, address, port, protocol):
    timestamp = evidence[0]
    packet = traffic.PacketEvent(timestamp + 10, '192.0.2.10', address, protocol, 50000, port)
    result = report(evidence, packets=[packet])
    assert 'Possible Wireshark association:' not in result
    assert 'No process metadata was present' in result


def test_incoming_snitch_port_is_not_treated_as_remote_port(evidence):
    csv_text = evidence[2].replace(',out,501,', ',in,501,')
    assert 'Possible Wireshark association:' not in report(evidence, csv_text=csv_text)


def test_matching_endpoint_outside_time_window_is_not_associated(evidence):
    timestamp, _, csv_text, _ = evidence
    packet = traffic.PacketEvent(timestamp + 301, '192.0.2.10', '203.0.113.5', 6, 50000, 443)
    events, _, _ = explanation.parse_snitch_csv(csv_text, timestamp - 1000, timestamp + 1000)
    assert not explanation._matching_packets(events[0], explanation._packet_index([packet]), [packet])


def test_no_snitch_or_micro_source_is_reported_as_unavailable(tmp_path, evidence):
    timestamp, _, _, packet = evidence
    result = explanation.build_explanation(
        start=timestamp-60, end=timestamp+60, capture_label='live', capture_status='paused',
        packets=[packet], packet_overflow=3, snitch_csv=None, snitch_status='authorization declined',
        micro_path=tmp_path / 'not-found.log',
    )
    assert 'MICRO SNITCH — unavailable' in result
    assert 'authorization declined' in result
    assert 'discarded 3 older records' in result
    assert 'missing match is not proof of absence or safety' in result


def test_unrecognized_micro_times_and_truncated_log_are_not_called_inactive(tmp_path, monkeypatch):
    monkeypatch.setattr(explanation, 'MIC_LOG_BYTES', 120)
    path = tmp_path / 'Micro Snitch.log'
    path.write_text(('prefix that will be cut\n' * 15) + 'unrecognized time: Audio Device became active\n')
    events, invalid, truncated = explanation.read_micro_log(path, 0, 2**32)
    assert not events
    assert invalid >= 1
    assert truncated


def test_optional_process_fields_are_read_only_when_supplied(evidence):
    fields = traffic.FIELDS + (
        'frame.number', 'ip.proto', 'tcp.srcport', 'tcp.dstport',
        'frame.darwin.process_info.pid', 'frame.darwin.process_info.pname',
    )
    values = {
        'frame.time_epoch': str(evidence[0]), 'ip.src': '192.0.2.10',
        'ip.dst': '203.0.113.5', '_ws.col.Protocol': 'TLS', 'frame.len': '120',
        'frame.number': '17', 'ip.proto': '6', 'tcp.srcport': '50000', 'tcp.dstport': '443',
        'frame.darwin.process_info.pid': '4242', 'frame.darwin.process_info.pname': 'Example',
    }
    summary = traffic.PacketSummary(fields=fields)
    summary.add_line('\t'.join(values.get(name, '') for name in fields))
    packet = summary.events[0]
    assert (packet.protocol, packet.source_port, packet.destination_port) == (6, 50000, 443)
    assert (packet.frame_number, packet.process_id, packet.process_name) == (17, 4242, 'Example')
    assert 'process Example (PID 4242)' in report(evidence, packets=[packet])


def test_newer_wireshark_process_metadata_is_also_supported(evidence):
    fields = traffic.FIELDS + ('frame.process.pid', 'frame.process.name')
    values = {'frame.time_epoch': str(evidence[0]), 'ip.src': '192.0.2.10',
              'ip.dst': '203.0.113.5', '_ws.col.Protocol': 'TLS', 'frame.len': '80',
              'frame.process.pid': '77', 'frame.process.name': 'NewerCapture'}
    summary = traffic.PacketSummary(fields=fields)
    summary.add_line('\t'.join(values.get(name, '') for name in fields))
    assert (summary.events[0].process_id, summary.events[0].process_name) == (77, 'NewerCapture')


def test_field_discovery_does_not_request_unadvertised_fields(monkeypatch):
    import subprocess
    output = ('F\tSource port\ttcp.srcport\tFT_UINT16\ttcp\n'
              'F\tProcess name\tframe.darwin.process_info.pname\tFT_STRING\tframe\n')
    monkeypatch.setattr(traffic.subprocess, 'run', lambda *a, **kw:
                        subprocess.CompletedProcess(a[0], 0, stdout=output, stderr=''))
    traffic.supported_fields.cache_clear()
    fields = traffic.supported_fields('fixture-tshark')
    assert 'tcp.srcport' in fields
    assert 'frame.darwin.process_info.pname' in fields
    assert 'frame.process.pid' not in fields
    traffic.supported_fields.cache_clear()


def test_mixed_ip_layers_are_not_joined_to_an_unrelated_transport_port(evidence):
    fields = traffic.FIELDS + ('ip.proto', 'ipv6.nxt', 'tcp.srcport', 'tcp.dstport')
    values = {'frame.time_epoch': str(evidence[0]), 'ip.src': '192.0.2.1',
              'ip.dst': '203.0.113.5', 'ipv6.src': '2001:db8::1',
              'ipv6.dst': '2001:db8::2', '_ws.col.Protocol': 'TCP', 'frame.len': '80',
              'ip.proto': '6', 'ipv6.nxt': '6', 'tcp.srcport': '50000', 'tcp.dstport': '443'}
    summary = traffic.PacketSummary(fields=fields)
    summary.add_line('\t'.join(values.get(name, '') for name in fields))
    assert summary.events[0].protocol is None
    assert 'Possible Wireshark association:' not in report(evidence, packets=summary.events)
