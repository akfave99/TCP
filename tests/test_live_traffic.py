from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location('traffic_under_test', Path(__file__).resolve().parent.parent / 'desktop/traffic.py')
traffic = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = traffic
assert spec.loader
spec.loader.exec_module(traffic)


def test_summary_uses_packet_fields_and_does_not_infer_connections():
    s = traffic.PacketSummary()
    s.add_line('1000.5\t198.51.100.1\t\t192.0.2.3\t\tTCP\t100')
    s.add_line('1001.5\t\t2001:db8::1\t\t2001:db8::2\tUDP\t80')
    s.add_line('1002\t\t\t\t\tARP\t42')
    s.add_line('malformed')
    assert (s.frames, s.frame_bytes, s.non_ip, s.malformed) == (3, 222, 1, 1)
    assert s.protocols['TCP'] == 1
    assert s.endpoints[('198.51.100.1', '192.0.2.3')] == 1
    result = s.render('test source', file_capture=True)
    assert 'first 100,000 frames' in result
    assert 'Frames are not unique connections' in result
    assert 'process identity' in result


def test_bounded_cardinality_reports_untracked_observations(monkeypatch):
    monkeypatch.setattr(traffic, 'KEY_LIMIT', 1)
    s = traffic.PacketSummary()
    s.add_line('1\ta\t\tb\t\tTCP\t1')
    s.add_line('2\tc\t\td\t\tUDP\t1')
    assert s.overflow_protocols == 1 and s.overflow_endpoints == 1
    assert 'rankings may be incomplete' in s.render('test')


def test_live_and_file_commands_are_separate(tmp_path):
    live = traffic.live_args('en0')
    assert live[:5] == ['-l', '-n', '-p', '-i', 'en0']
    assert '-r' not in live and '-w' not in live
    saved = traffic.capture_args(tmp_path / 'evidence.pcapng')
    assert '-r' in saved and '-i' not in saved and '-w' not in saved
    assert str(traffic.FILE_PACKET_LIMIT) in saved


def test_hash_fingerprints_selected_file(tmp_path):
    import hashlib
    path = tmp_path / 'capture.pcap'
    path.write_bytes(b'fixture')
    digest, stamp = traffic.fingerprint(path)
    assert digest == hashlib.sha256(b'fixture').hexdigest()
    assert stamp[2] == len(b'fixture')


def test_default_interface_requires_valid_default_route(monkeypatch):
    import subprocess
    monkeypatch.setattr(traffic.subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout='  interface: en0\n', stderr=''))
    assert traffic.default_interface() == 'en0'
    monkeypatch.setattr(traffic.subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout='', stderr='error'))
    import pytest
    with pytest.raises(RuntimeError):
        traffic.default_interface()


def test_saved_capture_query_is_exact_and_counts_frames_not_connections():
    s = traffic.PacketSummary(query='192.0.2.3')
    s.add_line('1\t198.51.100.1\t\t192.0.2.3\t\tTCP\t10')
    s.add_line('2\t198.51.100.1\t\t192.0.2.30\t\tTCP\t10')
    s.add_line('3\t192.0.2.3\t\t198.51.100.1\t\tUDP\t10')
    assert s.query_matches == 2
    assert s.query_first == 1 and s.query_last == 3
    assert '2 frames in the analyzed portion' in s.render('fixture', file_capture=True)
    assert 'does not prove absence' in s.render('fixture', file_capture=True)


def test_ipv6_query_matches_equivalent_address_forms():
    s = traffic.PacketSummary(query='2001:0db8:0:0:0:0:0:2')
    s.add_line('1\t\t2001:db8::1\t\t2001:db8::2\tUDP\t20')
    assert s.query_matches == 1
