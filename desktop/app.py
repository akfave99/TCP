"""Experimental desktop front end for the existing TCP data and helpers."""
from __future__ import annotations

import os
import shlex
import sys
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PySide6.QtCore import QProcess, QProcessEnvironment, Qt, QThread, Signal, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFileDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QMainWindow,
    QPushButton, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget, QMessageBox,
)
import rumps
import rumps.rumps as rumps_runtime

from call_tools import CallWatch, ConnectionPath, PathCapture
from data import read_findings, read_json_lines
from notifications import AlertTail, Notifications
from traffic import (PacketSummary, tshark_path, default_interface, live_args,
                     capture_args, fingerprint, supported_fields, FIELDS, FILE_PACKET_LIMIT)
from explanation import build_explanation

ROOT = Path(os.environ.get("TCP_HOME", "~/.tcp")).expanduser()
RESOURCE = Path(os.environ.get("RESOURCEPATH", Path(__file__).resolve().parent.parent))
SCRIPTS = RESOURCE / "scripts"
LITTLE_SNITCH_BINARY = Path('/Applications/Little Snitch.app/Contents/Components/littlesnitch')
MICRO_SNITCH_LOG = Path.home() / 'Library' / 'Logs' / 'Micro Snitch.log'
SOFTWARE_PRIVACY_NOTICE = (
    "TCP runs on Apple Silicon with macOS 26 or later. "
    "The integrations below use separately installed software and may require permissions or a separate license:\n\n"
    "• Wireshark/TShark: required for live traffic and saved capture analysis. "
    "Live capture also needs access to capture devices.\n"
    "• Little Snitch: optional; needed for its traffic evidence. Live access may request "
    "administrator approval and must be enabled in Little Snitch.\n"
    "• Micro Snitch: optional; needed for its camera and microphone activity log.\n"
    "• Ollama: optional; needed only for local language-model questions.\n\n"
    "TCP processes monitoring data locally and does not automatically upload your "
    "captures, logs, or findings to GitHub. Stored data and backups can contain sensitive "
    "information; review anything you choose to share. Screen sharing or computer-use "
    "assistants can expose what is visible in the window. GitHub and Homebrew may receive "
    "ordinary connection information when you download software.\n\n"
    "Use TCP only on systems and data you are authorized to monitor. "
    "It is not a malware scanner, and an observed association does not establish intent or wrongdoing."
)


class EncryptionWorker(QThread):
    finished_message = Signal(str)

    def __init__(self, source, destination, activate=False):
        super().__init__()
        self.source, self.destination, self.activate = source, destination, activate

    def run(self):
        try:
            from tcp.secure_db import create_key, encrypt_copy, activate_encryption
            if self.activate:
                target = activate_encryption(ROOT, create_key())
                self.finished_message.emit(f"Encrypted database activated at {target}; original plaintext is preserved. Refresh to use it.")
            else:
                encrypt_copy(self.source, self.destination, create_key())
                self.finished_message.emit(f"Verified encrypted copy saved to {self.destination}. The original remains unchanged; use Choose database to open the copy.")
        except Exception as exc:
            self.finished_message.emit(f"Could not create encrypted copy: {exc}")


class HashWorker(QThread):
    result = Signal(object, object, object)

    def __init__(self, path):
        super().__init__()
        self.path = path

    def run(self):
        try:
            digest, stamp = fingerprint(self.path, self.isInterruptionRequested)
            self.result.emit(digest, stamp, None)
        except Exception as exc:
            self.result.emit(None, None, str(exc))


class FieldDiscoveryWorker(QThread):
    result = Signal(object, str)

    def run(self):
        try:
            binary = tshark_path()
            if not binary:
                raise RuntimeError('TShark was not found')
            self.result.emit(supported_fields(binary), '')
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
            self.result.emit(FIELDS, str(exc))


class ExplainWorker(QThread):
    result = Signal(str)

    def __init__(self, context):
        super().__init__()
        self.context = context

    def run(self):
        try:
            self.result.emit(build_explanation(**self.context))
        except Exception as exc:
            self.result.emit(f'Could not build the explanation: {exc}')


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        from tcp.secure_db import resolve_db_path
        self.database = resolve_db_path(ROOT)
        self.worker = None
        self.integrity_ok = False
        self.protected_buttons = []
        self.call_watch = None
        self.connection_path = None
        self.setWindowTitle("TCP by akfave99 — findings and evidence")
        self.resize(1050, 720)
        artwork = RESOURCE / "assets" / "public" / "tcp-icon.png"
        if artwork.is_file():
            self.setWindowIcon(QIcon(str(artwork)))
        self.packet_fields = None
        self.field_worker = None
        self.field_warning = ''
        self.pending_capture_path = None
        self.live_proc = QProcess(self)
        self.live_proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        self.live_proc.started.connect(self.live_started)
        self.live_proc.readyReadStandardOutput.connect(self.read_live)
        self.live_proc.readyReadStandardError.connect(self.read_live_error)
        self.live_proc.finished.connect(self.live_finished)
        self.live_proc.errorOccurred.connect(self.live_error)
        self.live_summary = PacketSummary()
        self.live_buffer = bytearray()
        self.live_stderr = ''
        self.live_interface = None
        self.live_paused = False
        self.live_restarting = False
        self.file_proc = QProcess(self)
        self.file_proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        self.file_proc.readyReadStandardOutput.connect(self.read_file_packets)
        self.file_proc.readyReadStandardError.connect(self.read_file_error)
        self.file_proc.finished.connect(self.file_finished)
        self.file_proc.errorOccurred.connect(self.file_error)
        self.file_buffer = bytearray()
        self.file_stderr = ''
        self.file_summary = None
        self.file_hash_worker = None
        self.file_hash = None
        self.file_stamp = None
        self.file_finished_code = None
        self.file_path = None
        self.file_valid = False
        self.file_stable = False
        self.explain_after_file = False
        self.explain_worker = None
        self.explain_context = None
        self.explain_snitch_buffer = bytearray()
        self.explain_snitch_error = bytearray()
        self.explain_snitch_overflow = False
        self.explain_proc = QProcess(self)
        self.explain_proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        self.explain_proc.readyReadStandardOutput.connect(self.read_explain_snitch)
        self.explain_proc.readyReadStandardError.connect(self.read_explain_snitch_error)
        self.explain_proc.finished.connect(self.explain_snitch_finished)
        self.explain_proc.errorOccurred.connect(self.explain_snitch_error_occurred)
        self.fetching_snitch = False
        self.snitch_buffer = bytearray()
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.proc.readyReadStandardOutput.connect(self.read_process)
        self.proc.finished.connect(self.process_finished)
        self.proc.errorOccurred.connect(self.process_error)
        self.setCentralWidget(QWidget())
        layout = QVBoxLayout(self.centralWidget())
        header = QHBoxLayout()
        artwork_label = QLabel()
        if artwork.is_file():
            artwork_label.setPixmap(QPixmap(str(artwork)).scaled(74, 64, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        header.addWidget(artwork_label)
        brand = QVBoxLayout()
        brand_title = QLabel('TCP')
        brand_title.setStyleSheet('font-size: 22px; font-weight: 700;')
        brand.addWidget(brand_title)
        author = QLabel('by akfave99')
        author.setStyleSheet('font-size: 12px;')
        brand.addWidget(author)
        header.addLayout(brand)
        header.addStretch(1)
        self.explain_source = QComboBox()
        self.explain_source.addItem('Live Wireshark traffic', 'live')
        self.explain_source.addItem('Saved Wireshark capture', 'saved')
        self.explain_source.setToolTip('Choose live traffic or a previously saved capture for the explanation.')
        header.addWidget(self.explain_source)
        self.explain_button = QPushButton("Explain what's happening")
        self.explain_button.clicked.connect(self.explain_activity)
        self.protected_buttons.append(self.explain_button)
        header.addWidget(self.explain_button)
        layout.addLayout(header)
        privacy_note = QLabel("Monitoring data is processed locally; integrations need separately installed software.")
        privacy_note.setWordWrap(True)
        layout.addWidget(privacy_note)
        self.status = QLabel("Loading existing TCP findings…")
        layout.addWidget(self.status)
        self.filter = QLineEdit(); self.filter.setPlaceholderText("Filter findings by text")
        self.filter.textChanged.connect(self.apply_filter); layout.addWidget(self.filter)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Time", "Process", "PID", "Rule", "Severity", "Finding", "ID"])
        self.table.setSortingEnabled(True); self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True); layout.addWidget(self.table)
        buttons = QGridLayout()
        for index, (text, callback) in enumerate([("Refresh", self.refresh), ("Choose database…", self.choose_database), ("Encrypt copy…", self.encrypt_copy), ("Activate encryption…", self.activate_encryption), ("Little Snitch live…", self.snitch_live), ("Little Snitch CSV…", self.snitch_csv),
                               ("Micro Snitch helper", lambda: self.run_helper("mic")),
                               ("Show saved correlations", self.correlations),
                               ("Licenses and notices", self.show_licenses),
                               ("Required software and privacy…", self.show_software_privacy),
                               ("Call Watch…", self.show_call_watch),
                               ("Connection Path…", self.show_connection_path)]):
            b = QPushButton(text); b.clicked.connect(callback); buttons.addWidget(b, index // 4, index % 4)
            if text not in ("Refresh", "Choose database…", "Show saved correlations", "Licenses and notices", "Required software and privacy…"):
                self.protected_buttons.append(b)
        layout.addLayout(buttons)
        trust = QPushButton("Review update trust…"); trust.clicked.connect(self.review_trust); layout.addWidget(trust)
        controls = QHBoxLayout()
        self.live_status = QLabel("Live Wireshark: waiting for integrity check")
        controls.addWidget(self.live_status, 1)
        self.live_toggle = QPushButton("Pause live capture")
        self.live_toggle.clicked.connect(self.toggle_live)
        controls.addWidget(self.live_toggle)
        self.capture_query = QLineEdit()
        self.capture_query.setPlaceholderText("Optional exact IP or protocol")
        self.capture_query.setMinimumWidth(230)
        self.capture_query.setToolTip("Counts exact IP addresses or TShark protocol labels, not domains or process names.")
        controls.addWidget(self.capture_query)
        self.file_button = QPushButton("Analyze saved capture…")
        self.file_button.clicked.connect(self.shark)
        self.protected_buttons.append(self.file_button)
        controls.addWidget(self.file_button)
        layout.addLayout(controls)
        self.traffic_view = QTextEdit(); self.traffic_view.setReadOnly(True)
        self.traffic_view.setMinimumHeight(150)
        self.traffic_view.setPlainText("Live packet summary will appear here.")
        layout.addWidget(self.traffic_view)
        self.capture_view = QTextEdit(); self.capture_view.setReadOnly(True)
        self.capture_view.setMaximumHeight(190)
        self.capture_view.setPlainText("Saved capture evidence will appear here when selected.")
        layout.addWidget(self.capture_view)
        layout.addWidget(QLabel("Evidence and helper output — a time match alone is not attribution."))
        self.output = QTextEdit(); self.output.setReadOnly(True); layout.addWidget(self.output)
        self.refresh()
        self.live_timer = QTimer(self); self.live_timer.timeout.connect(self.update_live_view); self.live_timer.start(5000)
        self.route_timer = QTimer(self); self.route_timer.timeout.connect(self.check_live_route); self.route_timer.start(30000)
        self.check_integrity()

    def show_software_privacy(self):
        QMessageBox.information(self, "Required software and privacy", SOFTWARE_PRIVACY_NOTICE)

    def show_licenses(self):
        folder = RESOURCE / "ThirdPartyLicenses"
        if not folder.is_dir():
            folder = RESOURCE / "third_party"
        if not folder.is_dir() or not QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))):
            self.output.append(f"License notices are available in {folder}.")

    def check_integrity(self):
        try:
            from tcp._integrity import verify_integrity
            result = verify_integrity()
            self.integrity_ok = result.ok
            if not result.ok:
                self.output.append("Integrity check failed: " + result.describe() + ". Helpers and encryption are disabled until resolved.")
        except Exception as exc:
            self.integrity_ok = False
            self.output.append(f"Integrity check unavailable: {exc}. Helpers and encryption are disabled.")
        for button in self.protected_buttons:
            button.setEnabled(self.integrity_ok)
        if self.call_watch is not None:
            self.call_watch.toggle.setEnabled(self.integrity_ok)
            if not self.integrity_ok and self.call_watch.started_at is not None:
                self.call_watch.stop()
                self.call_watch.status.setText("Watching paused until integrity is trusted")
        if self.connection_path is not None and not self.integrity_ok:
            self.connection_path.refresh()
        self.live_toggle.setEnabled(self.integrity_ok)
        if self.integrity_ok and not self.live_paused and self.live_proc.state() == QProcess.ProcessState.NotRunning:
            self.start_live()
        elif not self.integrity_ok:
            self.live_status.setText("Live Wireshark: paused until integrity is trusted")
            if self.live_proc.state() != QProcess.ProcessState.NotRunning:
                self.live_proc.terminate()
        return self.integrity_ok

    def review_trust(self):
        from tcp._integrity import verify_integrity
        from tcp._integrity.keychain import set_root_hash
        if not getattr(sys, "frozen", False):
            self.output.append("Update trust can only be reviewed in the signed app bundle."); return
        check = verify_integrity(keychain_check=False)
        if not check.ok or not check.manifest_sha256:
            self.output.append("Files do not match their manifest. The update cannot be trusted."); return
        bundle = RESOURCE.parent.parent
        try:
            from Foundation import NSBundle
            expected_team = NSBundle.mainBundle().objectForInfoDictionaryKey_(
                "TCPSigningTeamIdentifier"
            )
            if not expected_team:
                self.output.append("The app does not declare a signing team. Trust was not changed."); return
            verified = subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)], capture_output=True, text=True, timeout=30)
            details = subprocess.run(["/usr/bin/codesign", "-dv", "--verbose=4", str(bundle)], capture_output=True, text=True, timeout=30)
            if verified.returncode or details.returncode or f"TeamIdentifier={expected_team}" not in details.stderr.splitlines():
                self.output.append("The app signature or team identity could not be verified. Trust was not changed."); return
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.output.append(f"Could not verify app signature: {exc}"); return
        answer = QMessageBox.question(self, "Trust this TCP update?", "The app's files match its manifest and its signature matches your Developer ID team. Trusting this update replaces the prior TCP integrity hash in Keychain. Continue?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if answer == QMessageBox.StandardButton.Yes:
            if not set_root_hash(check.manifest_sha256):
                self.output.append("Could not update the Keychain trust record."); return
            self.output.append("Updated the TCP integrity trust record.")
            self.check_integrity()

    def refresh(self):
        try:
            rows = read_findings(self.database)
            self.table.setSortingEnabled(False); self.table.setRowCount(len(rows))
            for i, row in enumerate(rows):
                for j, name in enumerate(("detected_at", "process_name", "pid", "rule", "severity", "message", "id")):
                    self.table.setItem(i, j, QTableWidgetItem(str(row[name] if row[name] is not None else "")))
            self.table.setSortingEnabled(True); self.apply_filter()
            self.status.setText(f"Showing up to 500 findings from {self.database}")
        except FileNotFoundError:
            self.table.setRowCount(0)
            self.status.setText("No database yet. Choose an existing database or follow the README sampling steps to start.")
        except Exception as exc:
            self.status.setText(f"Cannot read findings: {exc}")

    def apply_filter(self):
        needle = self.filter.text().casefold()
        for i in range(self.table.rowCount()):
            values = [self.table.item(i, j).text() for j in range(self.table.columnCount()) if self.table.item(i, j)]
            self.table.setRowHidden(i, bool(needle) and needle not in " ".join(values).casefold())

    def choose_database(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose TCP database", str(self.database.parent), "Databases (*.db);;All files (*)")
        if path:
            self.database = Path(path)
            self.refresh()

    def activate_encryption(self):
        if self.worker and self.worker.isRunning():
            self.output.append("Encryption is already running."); return
        answer = QMessageBox.question(self, "Activate encrypted storage?", "First stop all older TCP writers and scheduled samplers. The app will check the known launchd jobs and open database files, then create and verify an encrypted database. The plaintext original remains as a backup. Older versions do not use the encrypted database. Continue?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes: return
        self.worker = EncryptionWorker(self.database, None, activate=True)
        self.worker.finished_message.connect(self.encryption_finished)
        self.worker.start()

    def encryption_finished(self, message):
        self.output.append(message)
        from tcp.secure_db import resolve_db_path
        try:
            self.database = resolve_db_path(ROOT)
            self.refresh()
        except Exception as exc:
            self.output.append(f"Cannot select active database: {exc}")

    def encrypt_copy(self):
        if self.worker and self.worker.isRunning():
            self.output.append("Encryption is already running."); return
        path, _ = QFileDialog.getSaveFileName(self, "Save encrypted database copy", str(self.database.parent / "tcp-encrypted.db"), "Databases (*.db)")
        if not path: return
        self.output.append("Creating an encrypted copy; the original database will be preserved.")
        self.worker = EncryptionWorker(self.database, Path(path))
        self.worker.finished_message.connect(self.output.append)
        self.worker.start()

    def snitch_live(self):
        if self.proc.state() != QProcess.ProcessState.NotRunning:
            self.output.append("A helper is already running."); return
        binary = str(LITTLE_SNITCH_BINARY)
        if not LITTLE_SNITCH_BINARY.is_file():
            self.output.append("Little Snitch command was not found."); return
        begin = (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        command = f"'{binary}' --user {os.getuid()} log-traffic --begin-date '{begin}'"
        escaped = command.replace("\\", "\\\\").replace('"', '\\"')
        self.output.append("Reading the last hour of Little Snitch traffic. macOS may request administrator authorization; Terminal access must be enabled in Little Snitch.")
        self.fetching_snitch = True
        self.snitch_buffer.clear()
        self.proc.start("/usr/bin/osascript", ["-e", f'do shell script "{escaped}" with administrator privileges'])

    def snitch_csv(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Little Snitch log-traffic CSV", "", "CSV files (*.csv);;All files (*)")
        if path: self.run_helper("snitch", ["--traffic-csv", path])

    def discover_packet_fields(self):
        if self.field_worker and self.field_worker.isRunning():
            return
        self.live_status.setText('Checking which Wireshark metadata fields are available…')
        self.field_worker = FieldDiscoveryWorker()
        self.field_worker.result.connect(self.packet_fields_ready)
        self.field_worker.start()

    def packet_fields_ready(self, fields, warning):
        self.packet_fields = tuple(fields)
        self.field_warning = warning
        if self.integrity_ok and not self.live_paused:
            self.start_live()
        if self.pending_capture_path:
            path = self.pending_capture_path
            self.pending_capture_path = None
            self.analyze_capture(path)

    def open_explanation_dialog(self):
        previous = getattr(self, 'explain_dialog', None)
        if previous:
            previous.close()
            previous.deleteLater()
        self.explain_dialog = QDialog(self)
        self.explain_dialog.setWindowTitle("TCP — Explain what's happening")
        self.explain_dialog.resize(950, 720)
        layout = QVBoxLayout(self.explain_dialog)
        layout.addWidget(QLabel('Evidence from Little Snitch, Micro Snitch, and Wireshark'))
        self.explain_view = QTextEdit()
        self.explain_view.setReadOnly(True)
        self.explain_view.setPlainText('Collecting local evidence. Little Snitch may ask for administrator authorization; you can skip it and still see the other sources.')
        layout.addWidget(self.explain_view)
        buttons = QHBoxLayout()
        self.explain_skip = QPushButton('Skip Little Snitch')
        self.explain_skip.clicked.connect(self.skip_explain_snitch)
        buttons.addWidget(self.explain_skip)
        buttons.addStretch(1)
        close = QPushButton('Close')
        close.clicked.connect(self.explain_dialog.close)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self.explain_dialog.show()

    def explain_activity(self):
        if self.explain_context is not None or (self.explain_worker and self.explain_worker.isRunning()):
            if getattr(self, 'explain_dialog', None):
                self.explain_dialog.show()
                self.explain_dialog.raise_()
            return
        if self.explain_source.currentData() == 'saved' and not self.file_valid:
            if (self.file_proc.state() != QProcess.ProcessState.NotRunning or
                    (self.file_hash_worker and self.file_hash_worker.isRunning()) or self.pending_capture_path):
                self.explain_after_file = True
                self.capture_view.setPlainText('Analyzing the saved capture; an explanation will open when it is ready.')
                return
            path, _ = QFileDialog.getOpenFileName(self, 'Choose a saved Wireshark capture to explain', '', 'Packet captures (*.pcap *.pcapng *.cap);;All files (*)')
            if path:
                self.explain_after_file = True
                self.analyze_capture(Path(path))
            return
        self.begin_explanation()

    def begin_explanation(self):
        saved = self.explain_source.currentData() == 'saved'
        if saved:
            if not self.file_valid or self.file_summary.first is None or self.file_summary.last is None:
                self.capture_view.setPlainText('This capture has no usable packet timestamps, so its events cannot be aligned with the other sources.')
                return
            # Include nearby source records around the capture's observed range.
            start = self.file_summary.first - 300
            end = self.file_summary.last + 300
            summary = self.file_summary
            label = f'Saved capture {self.file_path}; SHA-256 {self.file_hash}'
            stable = self.file_stable
            try:
                stat = self.file_path.stat()
                stable = stable and self.file_stamp == (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            except OSError:
                stable = False
            status = f'Analyzed at most the first {FILE_PACKET_LIMIT:,} frames; explanation period extends five minutes beyond the observed capture range.'
            if not stable:
                status += ' WARNING: the capture changed or became unavailable; results are provisional.'
        else:
            end = time.time()
            start = end - 3600
            summary = self.live_summary
            label = f'Live TShark session on {self.live_interface or "no interface"}'
            status = self.live_status.text() + '; the period is the previous hour and capture may cover only part of it.'
            if self.live_stderr.strip():
                status += ' Capture diagnostics: ' + self.live_stderr.strip()[-500:]
        if saved and self.file_stderr.strip():
            status += ' TShark diagnostics: ' + self.file_stderr.strip()[-500:]
        if self.field_warning:
            status += ' Optional Wireshark field discovery failed: ' + self.field_warning
        self.explain_context = {
            'start': start, 'end': end, 'capture_label': label, 'capture_status': status,
            'packets': tuple(summary.events), 'packet_overflow': summary.dropped_events,
            'snitch_csv': None, 'snitch_status': 'Little Snitch was not collected',
            'micro_path': MICRO_SNITCH_LOG,
        }
        self.open_explanation_dialog()
        self.explain_button.setEnabled(False)
        self.explain_snitch_buffer.clear()
        self.explain_snitch_error.clear()
        self.explain_snitch_overflow = False
        self.explain_snitch_skipped = False
        self.explain_waiting_snitch = True
        self.request_explain_snitch(start, end)

    def request_explain_snitch(self, start, end):
        binary = LITTLE_SNITCH_BINARY
        if not binary.is_file():
            self.finish_explain_snitch(None, 'Little Snitch command was not found.')
            return
        try:
            begin = datetime.fromtimestamp(start).strftime('%Y-%m-%d %H:%M:%S')
            finish = datetime.fromtimestamp(end).strftime('%Y-%m-%d %H:%M:%S')
        except (ValueError, OverflowError, OSError):
            self.finish_explain_snitch(None, 'The capture timestamps cannot be used to query Little Snitch.')
            return
        command = (f'{shlex.quote(str(binary))} --user {os.getuid()} log-traffic '
                   f'--begin-date {shlex.quote(begin)} --end-date {shlex.quote(finish)}')
        escaped = command.replace('\\', '\\\\').replace('"', '\\"')
        self.explain_proc.start('/usr/bin/osascript', ['-e', f'do shell script "{escaped}" with administrator privileges'])

    def read_explain_snitch(self):
        self.explain_snitch_buffer.extend(bytes(self.explain_proc.readAllStandardOutput()))
        if len(self.explain_snitch_buffer) > 20_000_000:
            self.explain_snitch_overflow = True
            self.explain_proc.kill()

    def read_explain_snitch_error(self):
        self.explain_snitch_error.extend(bytes(self.explain_proc.readAllStandardError()))
        if len(self.explain_snitch_error) > 12000:
            del self.explain_snitch_error[:-12000]

    def skip_explain_snitch(self):
        if not getattr(self, 'explain_waiting_snitch', False):
            return
        self.explain_snitch_skipped = True
        if self.explain_proc.state() != QProcess.ProcessState.NotRunning:
            self.explain_proc.kill()
        else:
            self.finish_explain_snitch(None, 'Skipped by the user.')

    def explain_snitch_finished(self, code, _status):
        self.read_explain_snitch()
        self.read_explain_snitch_error()
        if not getattr(self, 'explain_waiting_snitch', False):
            return
        if self.explain_snitch_skipped:
            self.finish_explain_snitch(None, 'Skipped by the user.')
        elif self.explain_snitch_overflow:
            self.finish_explain_snitch(None, 'Little Snitch output exceeded the 20 MB in-memory limit.')
        elif code:
            detail = self.explain_snitch_error.decode('utf-8', 'replace').strip()[-400:]
            self.finish_explain_snitch(None, f'Collection failed or authorization was declined. {detail}')
        else:
            csv_text = self.explain_snitch_buffer.decode('utf-8-sig', 'replace')
            self.finish_explain_snitch(csv_text, 'Collected from Little Snitch log-traffic.')

    def explain_snitch_error_occurred(self, _error):
        if (getattr(self, 'explain_waiting_snitch', False) and
                self.explain_proc.state() == QProcess.ProcessState.NotRunning):
            if self.explain_snitch_skipped:
                self.finish_explain_snitch(None, 'Skipped by the user.')
            elif self.explain_snitch_overflow:
                self.finish_explain_snitch(None, 'Little Snitch output exceeded the 20 MB in-memory limit.')
            else:
                self.finish_explain_snitch(None, 'Could not start Little Snitch collection: ' + self.explain_proc.errorString())

    def finish_explain_snitch(self, csv_text, status):
        if not getattr(self, 'explain_waiting_snitch', False) or self.explain_context is None:
            return
        self.explain_waiting_snitch = False
        self.explain_skip.setEnabled(False)
        self.explain_view.setPlainText('Reading Micro Snitch and comparing the available evidence…')
        self.explain_context['snitch_csv'] = csv_text
        self.explain_context['snitch_status'] = status
        self.explain_snitch_buffer.clear()
        self.explain_snitch_error.clear()
        self.explain_worker = ExplainWorker(self.explain_context)
        self.explain_worker.result.connect(self.explanation_ready)
        self.explain_worker.finished.connect(self.explanation_finished)
        self.explain_worker.start()

    def explanation_ready(self, text):
        self.explain_view.setPlainText(text)

    def explanation_finished(self):
        self.explain_context = None
        self.explain_button.setEnabled(self.integrity_ok)

    def start_live(self):
        if not self.integrity_ok or self.live_paused or self.live_proc.state() != QProcess.ProcessState.NotRunning:
            return
        binary = tshark_path()
        if not binary:
            self.live_status.setText("Live Wireshark: TShark not found. Install Wireshark.")
            return
        if self.packet_fields is None:
            self.discover_packet_fields()
            return
        try:
            interface = default_interface()
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
            self.live_status.setText(f"Live Wireshark: {exc}. Will retry.")
            return
        self.live_interface = interface
        self.live_summary = PacketSummary(fields=self.packet_fields)
        self.live_buffer.clear(); self.live_stderr = ''
        self.live_status.setText(f"Live Wireshark: starting on {interface}…")
        self.live_proc.start(binary, live_args(interface, self.packet_fields))

    def live_started(self):
        self.live_status.setText(f"Live Wireshark: capturing on {self.live_interface}")

    def toggle_live(self):
        self.live_paused = not self.live_paused
        self.live_toggle.setText("Resume live capture" if self.live_paused else "Pause live capture")
        if self.live_paused:
            self.live_restarting = False
            if self.live_proc.state() != QProcess.ProcessState.NotRunning:
                self.live_proc.terminate()
            self.live_status.setText("Live Wireshark: paused")
        else:
            self.start_live()

    def check_live_route(self):
        if self.live_paused or not self.integrity_ok:
            return
        if self.live_proc.state() == QProcess.ProcessState.NotRunning:
            self.start_live(); return
        try:
            interface = default_interface()
        except (OSError, subprocess.TimeoutExpired, RuntimeError):
            return
        if self.live_interface and interface != self.live_interface:
            self.live_restarting = True
            self.live_status.setText(f"Default interface changed to {interface}; restarting capture…")
            self.live_proc.terminate()

    @staticmethod
    def consume_packet_data(data, buffer, summary):
        buffer.extend(data)
        while True:
            pos = buffer.find(b'\n')
            if pos < 0:
                break
            line = bytes(buffer[:pos]); del buffer[:pos + 1]
            summary.add_line(line.decode('utf-8', 'replace'))
        if len(buffer) > 65536:
            buffer.clear(); summary.malformed += 1

    def read_live(self):
        self.consume_packet_data(bytes(self.live_proc.readAllStandardOutput()), self.live_buffer, self.live_summary)
        if self.live_proc.state() == QProcess.ProcessState.Running:
            self.live_status.setText(f"Live Wireshark: capturing on {self.live_interface}")

    def read_live_error(self):
        text = bytes(self.live_proc.readAllStandardError()).decode('utf-8', 'replace')
        self.live_stderr = (self.live_stderr + text)[-12000:]

    def live_error(self, error):
        self.live_status.setText(f"Live Wireshark error: {self.live_proc.errorString()}. Will retry.")

    def live_finished(self, code, _status):
        self.read_live(); self.read_live_error()
        if self.live_buffer:
            self.live_summary.add_line(self.live_buffer.decode('utf-8', 'replace')); self.live_buffer.clear()
        self.update_live_view()
        if self.live_restarting:
            self.live_restarting = False
            QTimer.singleShot(0, self.start_live)
        elif self.live_paused:
            self.live_status.setText("Live Wireshark: paused")
        elif not self.integrity_ok:
            self.live_status.setText("Live Wireshark: paused until integrity is trusted")
        else:
            detail = self.live_stderr.strip().replace('\n', ' ')
            self.live_status.setText(f"Live Wireshark stopped (code {code}). Check capture permissions and interface; retrying in 30 seconds. {detail[-400:]}")

    def update_live_view(self):
        source = f"Live Wireshark / TShark • interface {self.live_interface or 'not selected'}"
        text = self.live_summary.render(source)
        if self.live_stderr.strip():
            text += "\nCapture diagnostics (may report dropped packets): " + self.live_stderr.strip()[-800:]
        self.traffic_view.setPlainText(text)

    def call_capture_state(self):
        running = (self.integrity_ok and not self.live_paused and not self.live_restarting
                   and self.live_proc.state() == QProcess.ProcessState.Running)
        return self.live_interface if running else None, self.live_status.text()

    def path_capture(self, saved):
        if not self.integrity_ok:
            return PathCapture(None, 'Connection analysis is paused until integrity is trusted.')
        if saved:
            if not self.file_valid or self.file_summary is None:
                return PathCapture(None, 'Use Analyze saved capture in TCP to load a capture.')
            label = f'Saved capture: {self.file_path.name}. At most the first {FILE_PACKET_LIMIT:,} frames.'
            try:
                stat = self.file_path.stat()
                stable = self.file_stable and self.file_stamp == (
                    stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            except OSError:
                stable = False
            if not stable:
                label += ' The file changed or became unavailable. Results are provisional.'
            return PathCapture(self.file_summary, label)
        return PathCapture(self.live_summary, self.live_status.text() + ' · Previous hour.',
                           self.live_interface, time.time() - 3600)

    def show_call_watch(self):
        if not self.integrity_ok:
            return
        if self.call_watch is None:
            self.call_watch = CallWatch(MICRO_SNITCH_LOG, self.call_capture_state)
            self.call_watch.setWindowIcon(self.windowIcon())
        self.call_watch.toggle.setEnabled(True)
        show_main_window(self.call_watch)

    def show_connection_path(self):
        if not self.integrity_ok:
            return
        if self.connection_path is None:
            self.connection_path = ConnectionPath(self.path_capture)
            self.connection_path.setWindowIcon(self.windowIcon())
        self.connection_path.refresh()
        show_main_window(self.connection_path)

    def shark(self):
        if self.file_proc.state() != QProcess.ProcessState.NotRunning or (self.file_hash_worker and self.file_hash_worker.isRunning()):
            self.capture_view.setPlainText("A saved capture is already being analyzed."); return
        path, _ = QFileDialog.getOpenFileName(self, "Analyze a saved Wireshark capture", "", "Packet captures (*.pcap *.pcapng *.cap);;All files (*)")
        if path:
            self.explain_source.setCurrentIndex(self.explain_source.findData('saved'))
            self.analyze_capture(Path(path))

    def analyze_capture(self, path):
        self.file_valid = False
        binary = tshark_path()
        if not binary:
            self.explain_after_file = False
            self.capture_view.setPlainText("Cannot analyze the capture: TShark was not found."); return
        if self.packet_fields is None:
            self.pending_capture_path = path
            self.capture_view.setPlainText('Checking Wireshark fields before analyzing the selected capture…')
            self.file_button.setEnabled(False)
            self.discover_packet_fields()
            return
        try:
            stat = path.stat()
            self.file_start_stamp = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
        except OSError as exc:
            self.explain_after_file = False
            self.file_button.setEnabled(self.integrity_ok)
            self.capture_view.setPlainText(f"Cannot read selected capture: {exc}"); return
        self.file_path = path; self.file_summary = PacketSummary(query=self.capture_query.text(), fields=self.packet_fields); self.file_buffer.clear()
        self.file_stderr = ''; self.file_hash = None; self.file_stamp = None; self.file_finished_code = None; self.file_hash_done = False
        self.capture_view.setPlainText(f"Analyzing and fingerprinting {path.name}…")
        self.file_button.setEnabled(False)
        self.file_hash_worker = HashWorker(path)
        self.file_hash_worker.result.connect(self.hash_finished)
        self.file_hash_worker.start()
        self.file_proc.start(binary, capture_args(path, self.packet_fields))

    def read_file_packets(self):
        if self.file_summary is not None:
            self.consume_packet_data(bytes(self.file_proc.readAllStandardOutput()), self.file_buffer, self.file_summary)

    def read_file_error(self):
        self.file_stderr = (self.file_stderr + bytes(self.file_proc.readAllStandardError()).decode('utf-8', 'replace'))[-12000:]

    def file_error(self, error):
        self.file_stderr += " " + self.file_proc.errorString()
        if self.file_proc.state() == QProcess.ProcessState.NotRunning:
            self.file_finished_code = -1
            self.render_file_result()

    def file_finished(self, code, _status):
        self.read_file_packets(); self.read_file_error()
        if self.file_buffer and self.file_summary is not None:
            self.file_summary.add_line(self.file_buffer.decode('utf-8', 'replace')); self.file_buffer.clear()
        self.file_finished_code = code
        self.render_file_result()

    def hash_finished(self, digest, stamp, error):
        self.file_hash, self.file_stamp = digest, stamp
        if error:
            self.file_stderr += " " + error
        self.file_hash_done = True
        self.render_file_result()

    def render_file_result(self):
        if self.file_finished_code is None or not getattr(self, 'file_hash_done', False):
            return
        self.file_button.setEnabled(self.integrity_ok)
        self.file_hash_done = False
        if self.file_finished_code != 0 or not self.file_hash:
            self.explain_after_file = False
            self.capture_view.setPlainText("Capture analysis failed: " + (self.file_stderr.strip()[-1200:] or "unknown error")); return
        try:
            stat = self.file_path.stat(); end_stamp = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
        except OSError:
            end_stamp = None
        stable = self.file_start_stamp == self.file_stamp == end_stamp
        self.file_valid = True
        self.file_stable = stable
        source = f"Saved capture: {self.file_path}\nSHA-256: {self.file_hash}"
        if not stable:
            source += "\nWARNING: file changed during analysis; results are provisional."
        text = self.file_summary.render(source, file_capture=True)
        if self.file_stderr.strip(): text += "\nTShark diagnostics: " + self.file_stderr.strip()[-800:]
        self.capture_view.setPlainText(text)
        if self.explain_after_file:
            self.explain_after_file = False
            self.explain_source.setCurrentIndex(self.explain_source.findData('saved'))
            QTimer.singleShot(0, self.begin_explanation)

    def shutdown(self):
        for window in (self.call_watch, self.connection_path):
            if window is not None:
                window.close()
        self.live_paused = True; self.live_restarting = False
        for proc in (self.live_proc, self.file_proc, self.proc, self.explain_proc):
            if proc.state() != QProcess.ProcessState.NotRunning:
                proc.terminate()
                if not proc.waitForFinished(1500):
                    proc.kill(); proc.waitForFinished(1500)
        if self.file_hash_worker and self.file_hash_worker.isRunning():
            self.file_hash_worker.requestInterruption()
            self.file_hash_worker.wait(3000)
        if self.field_worker and self.field_worker.isRunning():
            self.field_worker.wait(16000)
        if self.explain_worker and self.explain_worker.isRunning():
            self.explain_worker.wait(15000)

    def helper_environment(self):
        env = QProcessEnvironment.systemEnvironment()
        if getattr(sys, "frozen", False):
            lib = RESOURCE / "lib"
            env.insert("PYTHONHOME", str(RESOURCE))
            env.insert("PYTHONDONTWRITEBYTECODE", "1")
            env.insert("PYTHONPATH", os.pathsep.join((str(RESOURCE / "tcp_source"), str(lib / "python312.zip"), str(lib / "python3.12"))))
        return env

    def run_helper(self, name, extra=None):
        if self.proc.state() != QProcess.ProcessState.NotRunning:
            self.output.append("A helper is already running."); return
        script = SCRIPTS / f"{name}_helper.py"
        if not script.is_file():
            self.output.append(f"Helper not found: {script}"); return
        self.output.append(f"Running {name} helper; it may append to TCP's correlation log.")
        executable = sys.executable
        if getattr(sys, "frozen", False):
            executable = str(Path(sys.executable).with_name("python"))
        self.proc.setProcessEnvironment(self.helper_environment())
        self.proc.start(executable, [str(script), "--db-path", str(self.database), *(extra or [])])

    def read_process(self):
        data = bytes(self.proc.readAllStandardOutput())
        if self.fetching_snitch:
            self.snitch_buffer.extend(data)
            if len(self.snitch_buffer) > 20_000_000:
                self.proc.kill()
        else:
            self.output.insertPlainText(data.decode("utf-8", "replace"))

    def process_finished(self, code, _status):
        self.read_process()
        if self.fetching_snitch:
            self.fetching_snitch = False
            if code != 0 or len(self.snitch_buffer) > 20_000_000:
                self.snitch_buffer.clear()
                self.output.append("Little Snitch collection failed or exceeded 20 MB; verify permissions and Terminal access.")
                return
            data = bytes(self.snitch_buffer); self.snitch_buffer.clear()
            script = SCRIPTS / "snitch_helper.py"
            executable = str(Path(sys.executable).with_name("python")) if getattr(sys, "frozen", False) else sys.executable
            self.output.append("Correlating Little Snitch's traffic statistics; records stay in memory.")
            self.proc.setProcessEnvironment(self.helper_environment())
            self.proc.start(executable, [str(script), "--db-path", str(self.database), "--traffic-csv", "-"])
            self.proc.write(data); self.proc.closeWriteChannel()
            return
        self.output.append(f"Helper exited with code {code}.")

    def process_error(self, error):
        self.output.append(f"Helper process error: {error}: {self.proc.errorString()}")

    def correlations(self):
        path = ROOT / "logs" / "correlations.jsonl"
        try:
            rows, invalid = read_json_lines(path)
            self.output.append(f"Saved correlations from {path}; last 100 lines. Malformed lines: {invalid}.")
            for row in rows:
                self.output.append(str(row))
            self.output.append("These saved Wireshark helper matches use timing only; compatible captures can contain separate process metadata.")
        except Exception as exc:
            self.output.append(f"Cannot read correlations: {exc}")


def show_main_window(window):
    """Restore the existing window without starting a second app instance."""
    if window.isMinimized():
        window.showNormal()
    else:
        window.show()
    window.raise_()
    window.activateWindow()


class TCPApplicationDelegate(rumps_runtime.NSApp):
    """Preserve rumps' menu-bar delegate and handle Finder reopen events."""

    def applicationShouldHandleReopen_hasVisibleWindows_(self, application, visible):
        window = self._app.get("window")
        if window is not None:
            show_main_window(window)
        # The window has already been restored; skip AppKit's default handling.
        return False


class Tray(rumps.App):
    def __init__(self, qt_app, window):
        icon = RESOURCE / "assets" / "public" / "tcp-icon-128.png"
        super().__init__("TCP", icon=str(icon) if icon.is_file() else None, quit_button=None)
        self.qt_app, self.window = qt_app, window
        self.menu = [rumps.MenuItem("Open TCP", callback=self.show_window),
                     rumps.MenuItem("Call Watch…", callback=lambda _: self.window.show_call_watch()),
                     rumps.MenuItem("Connection Path…", callback=lambda _: self.window.show_connection_path()),
                     rumps.MenuItem("Refresh findings", callback=self.refresh),
                     rumps.MenuItem("Recent alerts", callback=None),
                     rumps.MenuItem("Quit TCP", callback=self.quit_app)]
        self.timer = rumps.Timer(self.tick, 0.05); self.timer.start()
        self.alert_tail = AlertTail(ROOT / "logs" / "alerts.jsonl")
        self.alert_tail.poll()  # Do not notify about history.
        self.notifier = Notifications()
        self.poll_timer = rumps.Timer(self.poll_alerts, 5); self.poll_timer.start()
        self.initialized = False

    def quit_app(self, _):
        self.window.shutdown()
        rumps.quit_application()

    def show_window(self, _):
        show_main_window(self.window)

    def refresh(self, _):
        self.window.refresh()
        menu = self.menu["Recent alerts"]
        if not len(menu):
            menu.add(rumps.MenuItem("Loading…", callback=None))
        menu.clear()
        try:
            alerts, invalid = read_json_lines(ROOT / "logs" / "alerts.jsonl", 10)
            for i, item in enumerate(alerts):
                label = f"{i+1}. {item.get('severity', '?')} · {item.get('process_name', '?')} · {item.get('rule', '?')}"
                menu.add(rumps.MenuItem(label[:160], callback=None))
            if not alerts: menu.add(rumps.MenuItem("No recent alert records", callback=None))
            if invalid: menu.add(rumps.MenuItem(f"{invalid} unreadable lines", callback=None))
        except Exception as exc:
            menu.add(rumps.MenuItem(f"Alerts unavailable: {exc}"[:160], callback=None))

    def poll_alerts(self, _):
        records = self.alert_tail.poll()
        if records:
            if self.window.call_watch is not None:
                self.window.call_watch.add_alerts(records)
            self.notifier.send(len(records))
            self.refresh(None)

    def tick(self, _):
        if not self.initialized:
            self.initialized = True
            self.refresh(None)
        self.qt_app.processEvents()


def main():
    show_call_tools = '--show-call-tools' in sys.argv
    show_meeting_records = '--show-meeting-records' in sys.argv
    qt = QApplication([arg for arg in sys.argv if arg not in ('--show-call-tools', '--show-meeting-records')])
    qt.setQuitOnLastWindowClosed(False)
    window = Window(); window.show()
    if show_call_tools:
        window.show_call_watch()
        window.show_connection_path()
    if show_meeting_records:
        window.show_call_watch()
        if window.call_watch is not None:
            window.call_watch.show_meeting_records()
    tray = Tray(qt, window)
    original_delegate = rumps_runtime.NSApp
    rumps_runtime.NSApp = TCPApplicationDelegate
    try:
        tray.run()
    finally:
        rumps_runtime.NSApp = original_delegate


if __name__ == "__main__":
    main()
