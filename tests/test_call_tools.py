from datetime import datetime
import gzip
import importlib
import json
import os
from pathlib import Path
import sys
import time

import pytest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
pytest.importorskip('PySide6')
from PySide6.QtWidgets import QApplication

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'desktop'))
tools = importlib.import_module('call_tools')
traffic = importlib.import_module('traffic')
webrtc = importlib.import_module('webrtc_stats')


def test_call_watch_ignores_history_stops_and_labels_sources(tmp_path, monkeypatch):
    qt = QApplication.instance() or QApplication([])
    now = time.time()
    monkeypatch.setattr(tools.time, 'time', lambda: now)
    stamp = datetime.fromtimestamp(now).strftime('%b %d, %Y at %I:%M:%S %p')
    log = tmp_path / 'micro.log'
    log.write_text(f'{stamp}: Audio Device became active: Historical fixture\n')
    capture = ['en0', 'Wireshark active']
    watch = tools.CallWatch(log, lambda: tuple(capture))
    watch.mic_off.setChecked(True)
    watch.show()
    watch.toggle.click()
    with log.open('a') as stream:
        stream.write(f'{stamp}: Audio Device became active: New fixture')
    watch.poll()
    assert watch.feed.toPlainText() == ''
    with log.open('a') as stream:
        stream.write(f'\n{stamp}: Video Device became active: Expected camera\n')
    capture[:] = [None, 'Wireshark paused']
    watch.poll()
    capture[:] = ['utun2', 'Wireshark active']
    watch.poll()
    watch.add_alerts([{'process_name': 'Fixture app', 'rule': 'ZSCORE_CPU'}])
    flags = watch.feed.toPlainText()
    assert 'Micro Snitch · Mic activity while expected off' in flags
    assert 'New fixture' in flags
    assert 'gap in packet evidence' in flags
    assert 'changed from en0 to utun2' in flags
    assert 'TCP sampler · Fixture app · ZSCORE_CPU' in flags
    assert 'Historical fixture' not in flags and 'Expected camera' not in flags
    watch.reject()
    qt.processEvents()
    assert not watch.timer.isActive()
    watch.add_alerts([{'process_name': 'After close'}])
    assert watch.feed.toPlainText() == flags


def test_connection_path_distinguishes_allocation_and_relay_use():
    fields = traffic.FIELDS + ('frame.process.name', 'stun.type', 'turnchannel.id')
    summary = traffic.PacketSummary(fields=fields)
    base = {'frame.time_epoch': '2000', 'ip.src': '192.0.2.5', 'ip.dst': '203.0.113.8',
            'frame.len': '80'}
    for row in ({'stun.type': '0x0103', 'frame.process.name': 'Example Call'},
                {'turnchannel.id': '0x4001', 'frame.process.name': 'Background App'},
                {'stun.type': '0x0101', 'frame.process.name': 'Example Call'},
                {'turnchannel.id': '00007', 'frame.process.name': 'Example Call'}):
        values = base | row
        summary.add_line('\t'.join(values.get(field, '') for field in fields))
    capture = tools.PathCapture(summary, 'Fixture traffic', 'utun2', 1000)
    selected = tools.describe_path(capture, 'example call')
    assert 'TURN Allocate success responses: 1' in selected
    assert 'STUN Binding frames: 1' in selected
    assert 'TURN ChannelData frames' not in selected
    assert 'tunnel-style interface on this Mac' in selected
    assert 'remote VPN: undetermined' in selected
    assert 'TURN ChannelData frames: 1' in tools.describe_path(capture)


def test_browser_import_resolves_only_selected_pair_and_keeps_addresses_private(tmp_path):
    rows = [
        {'id': 't', 'type': 'transport', 'selectedCandidatePairId': 'chosen'},
        {'id': 'chosen', 'type': 'candidate-pair', 'localCandidateId': 'local',
         'remoteCandidateId': 'remote', 'currentRoundTripTime': 0.02},
        {'id': 'local', 'type': 'local-candidate', 'candidateType': 'srflx'},
        {'id': 'remote', 'type': 'remote-candidate', 'candidateType': 'relay', 'address': '203.0.113.2'},
        {'id': 'unused', 'type': 'remote-candidate', 'candidateType': 'host'},
    ]
    snapshot = webrtc.describe_webrtc_report(rows)
    assert 'Remote candidate: relay (TURN)' in snapshot
    assert '20.0 ms' in snapshot
    assert '203.0.113.2' not in snapshot and 'host (endpoint interface)' not in snapshot
    assert 'No selected ICE pair' in webrtc.describe_webrtc_report(rows[1:])

    fields = {}
    for row in rows:
        for key, value in row.items():
            if key not in ('id', 'type'):
                fields[f'{row["id"]}-{key}'] = {'statsType': row['type'], 'values': json.dumps([value])}
    path = tmp_path / 'webrtc_internals_dump.gz'
    with gzip.open(path, 'wt') as stream:
        json.dump({'PeerConnections': {'fixture': {'stats': fields}}}, stream)
    assert 'Remote candidate: relay (TURN)' in webrtc.read_webrtc_report(path)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(webrtc, 'MAX_REPORT_BYTES', path.stat().st_size + 1)
        with pytest.raises(webrtc.DiagnosticError, match='unpacked'):
            webrtc.read_webrtc_report(path)


@pytest.mark.parametrize('provider', ['Teams', 'Zoom'])
def test_meeting_records_dialog_compares_a_local_export(tmp_path, monkeypatch, provider):
    qt = QApplication.instance() or QApplication([])
    now = datetime.fromisoformat('2026-12-18T20:30:00+00:00').timestamp()
    monkeypatch.setattr(tools.time, 'time', lambda: now)
    capture = ['en0', 'Wireshark active']
    watch = tools.CallWatch(tmp_path / 'micro.log', lambda: tuple(capture))
    watch.toggle.click()
    now += 25
    capture[:] = ['utun2', 'Wireshark active']
    watch.poll()
    watch.toggle.click()

    source = tmp_path / 'attendance.csv'
    paths = [str(source)]
    if provider == 'Teams':
        source.write_text('Name,Join Time,Email,Role\nGuest,2026-12-18T20:30:15Z,guest@example.com,Presenter\n')
    else:
        source.write_text('Name (Original Name),User Email,Join Time,In Waiting Room\n'
                          'Waiting only,,2026-12-18T20:30:10Z,Yes\n'
                          'Guest,guest@example.com,2026-12-18T20:30:15Z,No\n')
        roles = tmp_path / 'zoom.json'
        roles.write_text(json.dumps({'event': 'meeting.participant_role_changed', 'payload': {'object': {
            'id': '12345678901', 'uuid': 'meeting-1', 'participant': {
                'user_name': 'Guest', 'email': 'guest@example.com', 'date_time': '2026-12-18T20:30:20Z',
                'old_role': 'attendee', 'new_role': 'co-host',
            },
        }}}))
        paths.append(str(roles))
    monkeypatch.setattr(tools.QFileDialog, 'getOpenFileNames', lambda *_: (paths, ''))
    watch.show_meeting_records()
    dialog = watch.meeting_records
    dialog.participants.setPlainText('expected@example.com')
    dialog.expected_controls.setPlainText('expected@example.com')
    dialog.import_records()
    output = dialog.output.toPlainText()
    assert 'Review: Participant joined · Guest <guest@example.com> (outside expected list)' in output
    if provider == 'Teams':
        assert 'Review · Guest <guest@example.com> · presenter' in output
    else:
        assert 'Review: Role changed from attendee to co-host' in output
        assert '(+5s) · Wireshark · Capture interface changed from en0 to utun2.' in output
        assert 'Waiting only' not in output
    assert '(+10s) · Wireshark · Capture interface changed from en0 to utun2.' in output
    dialog.close()
    watch.close()
    qt.processEvents()
