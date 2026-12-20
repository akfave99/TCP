"""Local call-session signals and capture-path evidence."""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
import time
import zlib

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
    QPushButton, QVBoxLayout,
)

from explanation import parse_micro_event
from meeting_records import (
    LocalSignal, MeetingImportError, WatchHistory, describe_meeting, read_meeting_records,
)
from notifications import LogTail
from traffic import PacketSummary
from webrtc_stats import DiagnosticError, read_webrtc_report


def _display(value: object, limit: int = 200) -> str:
    return ''.join(c if c.isprintable() else ' ' for c in str(value))[:limit]


class CallWatch(QDialog):
    """Watch new local activity only during a user-started session."""

    def __init__(self, micro_log: Path, capture_state):
        super().__init__()
        self.setWindowTitle('TCP — Call Watch')
        self.resize(595, 405)
        self.micro_log = micro_log
        self.capture_state = capture_state
        self.tail = None
        self.started_at = None
        self.session_start = None
        self.session_end = None
        self.signals = deque(maxlen=150)
        self.discarded_signals = 0
        self.meeting_records = None
        self.last_interface = None
        self.had_capture = False
        self.timer = QTimer(self)
        self.timer.setInterval(2000)
        self.timer.timeout.connect(self.poll)
        self.finished.connect(self.finish_dialog)

        layout = QVBoxLayout(self)
        scope = QLabel('Local activity during this session. Use Meeting Records to compare it with a call export.')
        scope.setWordWrap(True)
        layout.addWidget(scope)
        controls = QHBoxLayout()
        self.toggle = QPushButton('Start watching')
        self.toggle.clicked.connect(self.toggle_session)
        controls.addWidget(self.toggle)
        self.mic_off = QCheckBox('Expect mic off')
        self.camera_off = QCheckBox('Expect camera off')
        controls.addWidget(self.mic_off)
        controls.addWidget(self.camera_off)
        self.on_top = QCheckBox('Keep on top')
        self.on_top.toggled.connect(self.set_on_top)
        controls.addWidget(self.on_top)
        layout.addLayout(controls)
        records_button = QPushButton('Meeting Records…')
        records_button.clicked.connect(self.show_meeting_records)
        layout.addWidget(records_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.status = QLabel('Ready to watch')
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.feed = QPlainTextEdit()
        self.feed.setReadOnly(True)
        self.feed.setMaximumBlockCount(150)
        self.feed.setPlaceholderText('Flags and their sources will appear here.')
        layout.addWidget(self.feed)

    def set_on_top(self, enabled):
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, enabled)
        self.show()

    def toggle_session(self):
        if self.started_at is not None:
            self.stop()
            return
        self.feed.clear()
        self.started_at = int(time.time())
        self.session_start = self.started_at
        self.session_end = None
        self.signals.clear()
        self.discarded_signals = 0
        self.last_interface = None
        self.had_capture = False
        self.tail = LogTail(self.micro_log)
        self.tail.poll_lines()  # Start at the current end, skipping older entries.
        self.toggle.setText('Stop watching')
        self.poll()
        self.timer.start()

    def stop(self):
        self.timer.stop()
        if self.started_at is not None:
            self.session_end = time.time()
        self.started_at = None
        self.tail = None
        self.toggle.setText('Start watching')
        self.status.setText('Watching stopped')

    def finish_dialog(self, _result):
        if self.started_at is not None:
            self.stop()

    def add_flag(self, source, message, timestamp=None):
        if timestamp is None:
            timestamp = time.time()
        when = datetime.fromtimestamp(timestamp)
        if self.started_at is not None:
            if len(self.signals) == self.signals.maxlen:
                self.discarded_signals += 1
            self.signals.append(LocalSignal(timestamp, source, message))
        self.feed.appendPlainText(f'{when:%H:%M:%S} · {source} · {message}')

    def poll(self):
        if self.tail is None:
            return
        interface, capture_status = self.capture_state()
        if interface and self.last_interface and interface != self.last_interface:
            self.add_flag('Wireshark', f'Capture interface changed from {self.last_interface} to {interface}.')
        if self.had_capture and not interface:
            self.add_flag('Wireshark', 'Live capture stopped. This creates a gap in packet evidence.')
        if interface:
            self.last_interface = interface
        self.had_capture = bool(interface)

        for line in self.tail.poll_lines():
            event = parse_micro_event(line.decode('utf-8', 'replace'))
            if event is None or event.timestamp < self.started_at:
                continue
            description = event.description.casefold()
            if self.mic_off.isChecked() and description.startswith('audio device became active'):
                self.add_flag('Micro Snitch', f'Mic activity while expected off. {event.description}', event.timestamp)
            if self.camera_off.isChecked() and description.startswith('video device became active'):
                self.add_flag('Micro Snitch', f'Camera activity while expected off. {event.description}', event.timestamp)
        micro_status = 'Micro Snitch log available' if self.tail.available else 'Micro Snitch log unavailable'
        self.status.setText(f'Watching since {datetime.fromtimestamp(self.started_at):%H:%M:%S}\n'
                            f'{capture_status} · {micro_status}')

    def add_alerts(self, records):
        if self.started_at is None:
            return
        for record in records:
            process = _display(record.get('process_name') or 'Unnamed process', 100)
            rule = _display(record.get('rule') or record.get('severity') or 'warning')
            self.add_flag('TCP sampler', f'{process} · {rule}')

    def history(self):
        end = time.time() if self.started_at is not None else self.session_end
        return WatchHistory(self.session_start, end, tuple(self.signals), self.discarded_signals)

    def show_meeting_records(self):
        if self.meeting_records is None:
            self.meeting_records = MeetingRecordsDialog(self, self.history)
        self.meeting_records.refresh()
        self.meeting_records.show()
        self.meeting_records.raise_()
        self.meeting_records.activateWindow()


class MeetingRecordsDialog(QDialog):
    def __init__(self, parent, history):
        super().__init__(parent)
        self.history = history
        self.records = None
        self.setWindowTitle('TCP — Meeting Records')
        self.resize(760, 535)
        layout = QVBoxLayout(self)
        scope = QLabel('Compare local Zoom or Microsoft Teams records with the current or last Call Watch session.')
        scope.setWordWrap(True)
        layout.addWidget(scope)

        roster = QHBoxLayout()
        self.participants = QPlainTextEdit()
        self.participants.setPlaceholderText('Expected participants\nOne email or display name per line')
        self.participants.setMaximumHeight(86)
        self.expected_controls = QPlainTextEdit()
        self.expected_controls.setPlaceholderText('Expected people with meeting controls\nOne email or display name per line')
        self.expected_controls.setMaximumHeight(86)
        roster.addWidget(self.participants)
        roster.addWidget(self.expected_controls)
        layout.addLayout(roster)

        actions = QHBoxLayout()
        self.zone = QLineEdit()
        self.zone.setPlaceholderText('Export timezone, e.g. America/Chicago')
        self.zone.setToolTip('Set this before importing timestamps that lack a UTC offset.')
        self.zone.setMaxLength(80)
        actions.addWidget(self.zone, 1)
        choose = QPushButton('Import meeting records…')
        choose.clicked.connect(self.import_records)
        actions.addWidget(choose)
        compare = QPushButton('Compare with Call Watch')
        compare.clicked.connect(self.refresh)
        actions.addWidget(compare)
        layout.addLayout(actions)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)
        self.refresh()

    def import_records(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, 'Choose local records for one meeting', '', 'Meeting records (*.csv *.tsv *.json)')
        if not paths:
            return
        self.records = None
        try:
            self.records = read_meeting_records([Path(path) for path in paths], self.zone.text())
        except MeetingImportError as exc:
            self.output.setPlainText(str(exc))
        except (OSError, ValueError, RecursionError):
            self.output.setPlainText('Could not read these files. Use Teams attendance CSV, Graph JSON, a Meeting event CSV, '
                                     'a Zoom Participants CSV, or saved Zoom meeting webhooks.')
        else:
            self.refresh()

    def refresh(self):
        if self.records is None:
            self.output.setPlainText('Import records for one meeting. Use email addresses where possible. Attendance roles have no change time.')
            return
        self.output.setPlainText(describe_meeting(
            self.records, self.history(), self.participants.toPlainText(), self.expected_controls.toPlainText()))


@dataclass(frozen=True)
class PathCapture:
    summary: PacketSummary | None
    scope: str
    interface: str | None = None
    since: float | None = None


def describe_path(capture: PathCapture, process: str = '') -> str:
    """Describe decoded TURN signals without identifying a remote participant."""
    scope = [capture.scope]
    if capture.interface:
        tunnel = re.fullmatch(r'(utun|tun|tap|ipsec|ppp)\d+', capture.interface)
        label = 'tunnel-style interface on this Mac' if tunnel else 'interface on this Mac'
        scope.append(f'Capture interface: {capture.interface} ({label}).')
    conclusions = [
        'Call server and remote VPN: undetermined from this capture alone. '
        'A visible address can belong to a service or intermediary.',
    ]
    if capture.summary is None:
        return '\n\n'.join((*scope, *conclusions))

    wanted = process.strip().casefold()
    counts = Counter()
    examples = {}
    examined = 0
    for packet in capture.summary.events:
        if capture.since is not None and packet.timestamp < capture.since:
            continue
        if wanted and wanted not in (packet.process_name.casefold(), packet.effective_name.casefold()):
            continue
        examined += 1
        if packet.turn_channel is not None and 0x4000 <= packet.turn_channel <= 0x7fff:
            signal = 'Decoded TURN ChannelData frames'
        elif packet.stun_type == 0x0103:
            signal = 'Decoded TURN Allocate success responses'
        elif packet.stun_type in (0x0001, 0x0011, 0x0101, 0x0111):
            signal = 'Decoded STUN Binding frames'
        else:
            continue
        counts[signal] += 1
        if signal not in examples or packet.timestamp > examples[signal].timestamp:
            examples[signal] = packet

    filter_label = f'Process metadata matches: {_display(process.strip(), 100)}' if wanted else 'All visible apps'
    scope.append(f'{filter_label} · {examined:,} retained timestamped frames inspected.')
    if capture.summary.dropped_events:
        scope.append(f'The capture buffer discarded {capture.summary.dropped_events:,} earlier frames.')
    if not {'stun.type', 'turnchannel.id'}.issubset(capture.summary.fields):
        scope.append('Some STUN or TURN fields are unavailable with this TShark configuration.')
    if wanted and not examined:
        conclusions.insert(0, 'No retained frames had matching process metadata. Clear the filter to inspect all visible traffic.')
    elif not counts:
        conclusions.insert(0, 'No decoded STUN Binding or TURN evidence in the examined frames. Encrypted or missing traffic can hide the path.')
    else:
        for label, count in counts.items():
            example = examples[label]
            endpoint = f'{_display(example.source or "?", 64)} → {_display(example.destination or "?", 64)}'
            conclusions.append(f'{label}: {count:,}\nExample: {endpoint}')
        conclusions.append('TURN ChannelData shows relay-formatted traffic in the capture. An Allocate success shows a relay was reserved. STUN Binding alone is a connectivity signal.')
        if not wanted:
            conclusions.append('Evidence can come from any visible app. Use a matching process filter when the capture supplies one.')
    return '\n\n'.join((*scope, *conclusions))


class ConnectionPath(QDialog):
    def __init__(self, capture_selection):
        super().__init__()
        self.capture_selection = capture_selection
        self.browser_report = ''
        self.setWindowTitle('TCP — Connection Path')
        self.resize(680, 470)
        layout = QVBoxLayout(self)
        controls = QHBoxLayout()
        self.source = QComboBox()
        self.source.addItem('Live traffic', 'live')
        self.source.addItem('Last analyzed saved capture', 'saved')
        self.source.addItem('Imported browser diagnostic', 'browser')
        controls.addWidget(self.source)
        self.process = QLineEdit()
        self.process.setPlaceholderText('Optional exact process name')
        self.process.setMaxLength(128)
        controls.addWidget(self.process, 1)
        refresh = QPushButton('Analyze path')
        refresh.clicked.connect(self.refresh)
        controls.addWidget(refresh)
        layout.addLayout(controls)
        import_button = QPushButton('Import WebRTC diagnostic…')
        import_button.clicked.connect(self.import_browser_report)
        layout.addWidget(import_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output)
        self.source.currentIndexChanged.connect(self.refresh)
        self.process.returnPressed.connect(self.refresh)

    def refresh(self):
        source = self.source.currentData()
        self.process.setEnabled(source != 'browser')
        if source == 'browser':
            self.output.setPlainText(self.browser_report or 'Choose Import WebRTC diagnostic to read a local report.')
            return
        capture = self.capture_selection(source == 'saved')
        self.output.setPlainText(describe_path(capture, self.process.text()))

    def import_browser_report(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Import WebRTC diagnostic', '',
                                              'WebRTC diagnostics (*.json *.txt *.gz)')
        if not path:
            return
        try:
            self.browser_report = read_webrtc_report(Path(path))
        except DiagnosticError as exc:
            self.browser_report = str(exc)
        except (OSError, EOFError, UnicodeError, ValueError, RecursionError, zlib.error):
            self.browser_report = 'Could not read this diagnostic. Choose a Chromium WebRTC internals dump or a JSON stats snapshot.'
        self.source.setCurrentIndex(self.source.findData('browser'))
        self.refresh()
