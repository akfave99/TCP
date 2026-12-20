from pathlib import Path
from types import SimpleNamespace
import importlib
import os
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication, QLabel, QPushButton

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "desktop"))
app = importlib.import_module("app")


def test_finder_reopen_restores_the_existing_window(tmp_path, monkeypatch):
    import tcp._integrity
    monkeypatch.setattr(app, "ROOT", tmp_path)
    monkeypatch.setattr(tcp._integrity, "verify_integrity",
                        lambda **kwargs: SimpleNamespace(ok=False, describe=lambda: "not trusted"))
    qt = QApplication.instance() or QApplication([])
    window = app.Window()
    window.show()
    window.hide()
    qt.processEvents()
    assert not window.isVisible()

    delegate = app.TCPApplicationDelegate.alloc().init()
    delegate._app = {"window": window}
    assert delegate.respondsToSelector_(b"applicationShouldHandleReopen:hasVisibleWindows:")
    assert delegate.applicationShouldHandleReopen_hasVisibleWindows_(None, False) is False
    qt.processEvents()
    assert window.isVisible()
    window.shutdown()
    window.close()


def test_main_installs_reopen_delegate_for_the_rumps_event_loop(monkeypatch):
    observed = []
    original = app.rumps_runtime.NSApp

    class FakeQt:
        def __init__(self, args):
            pass

        def setQuitOnLastWindowClosed(self, value):
            pass

    class FakeWindow:
        def show(self):
            pass

    class FakeTray:
        def __init__(self, qt, window):
            pass

        def run(self):
            observed.append(app.rumps_runtime.NSApp)

    monkeypatch.setattr(app, "QApplication", FakeQt)
    monkeypatch.setattr(app, "Window", FakeWindow)
    monkeypatch.setattr(app, "Tray", FakeTray)
    app.main()
    assert observed == [app.TCPApplicationDelegate]
    assert app.rumps_runtime.NSApp is original


def test_failed_integrity_disables_protected_actions(tmp_path, monkeypatch):
    import tcp._integrity
    monkeypatch.setattr(app, "ROOT", tmp_path)
    monkeypatch.setattr(tcp._integrity, "verify_integrity", lambda **kwargs: SimpleNamespace(ok=False, describe=lambda: "keychain mismatch"))
    q = QApplication.instance() or QApplication([])
    window = app.Window()
    assert not window.integrity_ok
    assert window.protected_buttons and all(not b.isEnabled() for b in window.protected_buttons)
    assert "integrity check failed" in window.output.toPlainText().lower()
    window.close()


def test_software_and_privacy_notice_is_available_without_trust(tmp_path, monkeypatch):
    import tcp._integrity
    monkeypatch.setattr(app, "ROOT", tmp_path)
    monkeypatch.setattr(tcp._integrity, "verify_integrity",
                        lambda **kwargs: SimpleNamespace(ok=False, describe=lambda: "not trusted"))
    shown = []
    monkeypatch.setattr(app.QMessageBox, "information", lambda *args: shown.append(args))
    q = QApplication.instance() or QApplication([])
    window = app.Window()
    button = next(b for b in window.findChildren(QPushButton)
                  if "Required software and privacy" in b.text())
    assert button.isEnabled()
    button.click()
    assert shown and "Wireshark/TShark" in shown[0][2]
    assert "does not automatically upload" in shown[0][2]
    assert "Screen sharing" in shown[0][2]
    assert "not a malware scanner" in shown[0][2]
    window.shutdown()
    window.close()


@pytest.mark.parametrize('capture_kind', ['live', 'saved'])
def test_explain_button_combines_sources_and_shows_branding(tmp_path, monkeypatch, capture_kind):
    from datetime import datetime, timezone
    import time
    import tcp._integrity

    now = time.time()
    timestamp = datetime.fromtimestamp(now, timezone.utc).isoformat()
    local = datetime.fromtimestamp(now).strftime('%b %d, %Y at %I:%M:%S %p')
    mic_log = tmp_path / 'Micro Snitch.log'
    mic_log.write_text(f'{local}: Audio Device became active: Fixture Microphone\n')
    csv_text = (
        'date,direction,ipAddress,protocol,port,connectCount,denyCount,connectingExecutable\n'
        f'{timestamp},out,203.0.113.5,6,443,1,0,/Applications/Fixture.app/Fixture\n'
    )
    monkeypatch.setattr(app, 'ROOT', tmp_path)
    monkeypatch.setattr(app, 'MICRO_SNITCH_LOG', mic_log)
    monkeypatch.setattr(tcp._integrity, 'verify_integrity',
                        lambda **kwargs: SimpleNamespace(ok=True))
    monkeypatch.setattr(app.Window, 'start_live', lambda self: None)
    monkeypatch.setattr(app.Window, 'request_explain_snitch',
                        lambda self, start, end: self.finish_explain_snitch(csv_text, 'fixture'))
    q = QApplication.instance() or QApplication([])
    window = app.Window()
    fields = app.FIELDS + ('frame.number', 'ip.proto', 'tcp.srcport', 'tcp.dstport',
                           'frame.darwin.process_info.pid', 'frame.darwin.process_info.pname')
    summary = app.PacketSummary(fields=fields)
    values = {'frame.time_epoch': str(now), 'ip.src': '192.0.2.1', 'ip.dst': '203.0.113.5',
              '_ws.col.Protocol': 'TCP', 'frame.len': '80', 'frame.number': '12', 'ip.proto': '6',
              'tcp.srcport': '50000', 'tcp.dstport': '443',
              'frame.darwin.process_info.pid': '1234', 'frame.darwin.process_info.pname': 'Fixture'}
    summary.add_line('\t'.join(values.get(field, '') for field in fields))
    if capture_kind == 'live':
        window.live_summary = summary
        window.live_interface = 'fixture0'
    else:
        capture = tmp_path / 'fixture.pcapng'
        capture.write_bytes(b'synthetic capture')
        stat = capture.stat()
        window.file_path = capture
        window.file_stamp = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
        window.file_hash = 'fixture-hash'
        window.file_stable = window.file_valid = True
        window.file_summary = summary
        window.explain_source.setCurrentIndex(window.explain_source.findData('saved'))
    assert 'TCP by akfave99' in window.windowTitle()
    assert not window.windowIcon().isNull()
    assert any(label.pixmap() is not None and not label.pixmap().isNull()
               for label in window.findChildren(QLabel))
    assert all('intego' not in button.text().lower() for button in window.findChildren(QPushButton))
    assert any('Required software and privacy' in button.text() for button in window.findChildren(QPushButton))
    assert 'does not automatically upload' in app.SOFTWARE_PRIVACY_NOTICE
    window.explain_button.click()
    deadline = time.monotonic() + 5
    while window.explain_context is not None and time.monotonic() < deadline:
        q.processEvents()
        time.sleep(0.01)
    q.processEvents()
    text = window.explain_view.toPlainText()
    assert 'LITTLE SNITCH' in text and 'Fixture.app' in text
    assert 'Fixture Microphone' in text
    assert 'Possible Wireshark association' in text
    assert 'process Fixture (PID 1234)' in text
    assert 'Timing alone does not establish' in text
    assert ('Saved capture' in text) == (capture_kind == 'saved')
    assert window.explain_button.isEnabled()
    window.shutdown()
    window.close()
