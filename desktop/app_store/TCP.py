"""The sandboxed TCP desktop application."""

from collections import deque
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import subprocess
from threading import Thread
import time

import AppKit as App
from Foundation import NSBundle, NSObject, NSURL
from PyObjCTools import AppHelper
import objc

from meeting_records import LocalSignal, REPORT_LIMIT, WatchHistory, describe_meeting, read_meeting_records
from webrtc_stats import read_webrtc_report

PRIVACY_URL = 'https://github.com/akfave99/TCP/blob/main/PRIVACY.md'
SUPPORT_URL = 'https://github.com/akfave99/TCP/issues'


def row(*views):
    stack = App.NSStackView.stackViewWithViews_(views)
    stack.setOrientation_(App.NSUserInterfaceLayoutOrientationHorizontal)
    stack.setSpacing_(10)
    return stack


def label(text):
    return App.NSTextField.labelWithString_(text)


def field(placeholder, width):
    view = App.NSTextField.alloc().initWithFrame_(App.NSMakeRect(0, 0, width, 25))
    view.setPlaceholderString_(placeholder)
    view.widthAnchor().constraintGreaterThanOrEqualToConstant_(width).setActive_(True)
    return view


def roster(text):
    return '\n'.join(value.strip() for line in text.splitlines()
                     for value in line.split(',') if value.strip())


class TCPWindow(NSObject):
    @objc.python_method
    def configure(self):
        self.process = None
        self.start_time = None
        self.end_time = None
        self.signals = deque(maxlen=REPORT_LIMIT)
        self.discarded = 0
        self.last_path = None
        self.records = None
        self.report = 'watch'

        window_styles = (App.NSWindowStyleMaskTitled | App.NSWindowStyleMaskClosable |
                         App.NSWindowStyleMaskMiniaturizable | App.NSWindowStyleMaskResizable)
        self.window = App.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            App.NSMakeRect(0, 0, 790, 525), window_styles, App.NSBackingStoreBuffered, False
        )
        self.window.setTitle_('TCP')
        self.window.setMinSize_(App.NSMakeSize(760, 430))
        self.window.center()

        self.watch_button = self.button('Start Live Call Watch', 'toggleWatch:')
        self.file_button = self.button('Review Saved Files', 'showFiles:')
        self.status = App.NSTextField.wrappingLabelWithString_(
            'Start a watch for connection changes, or review files saved from a meeting or browser.'
        )
        self.status.setTextColor_(App.NSColor.secondaryLabelColor())

        self.zone = field('e.g. America/Chicago', 190)
        self.zone.setAccessibilityLabel_('Export time zone')
        self.participants = field('Expected participants', 205)
        self.participants.setAccessibilityLabel_('Expected participant emails or names, separated by commas')
        self.controls = field('Expected hosts or presenters', 205)
        self.controls.setAccessibilityLabel_('Expected hosts or presenters, separated by commas')
        self.compare_button = self.button('Compare with Call Watch', 'compareMeeting:')
        self.compare_button.setEnabled_(False)

        self.import_row = row(
            self.button('Import Meeting Records…', 'importMeeting:'),
            self.button('Open WebRTC Diagnostic…', 'importWebRTC:'),
            self.compare_button,
        )
        self.roster_row = row(label('Export time zone'), self.zone, self.participants, self.controls)
        self.import_row.setHidden_(True)
        self.roster_row.setHidden_(True)

        self.output = App.NSTextView.alloc().init()
        self.output.setEditable_(False)
        self.output.setSelectable_(True)
        self.output.setFont_(App.NSFont.monospacedSystemFontOfSize_weight_(12.0, App.NSFontWeightRegular))
        self.output.setVerticallyResizable_(True)
        self.output.setHorizontallyResizable_(False)
        self.output.setAutoresizingMask_(App.NSViewWidthSizable)
        self.output.textContainer().setWidthTracksTextView_(True)
        self.output.setTextContainerInset_(App.NSMakeSize(9, 7))
        self.output.setAccessibilityLabel_('Evidence report')
        self.output.setString_(
            'Live Call Watch records connection availability and interface changes.\n'
            'File review opens Zoom or Teams attendance and saved WebRTC diagnostics.'
        )
        scroll = App.NSScrollView.alloc().init()
        scroll.setBorderType_(App.NSBezelBorder)
        scroll.setHasVerticalScroller_(True)
        scroll.setDocumentView_(self.output)

        layout = App.NSStackView.stackViewWithViews_((
            row(self.watch_button, self.file_button), self.status, self.import_row, self.roster_row, scroll
        ))
        layout.setOrientation_(App.NSUserInterfaceLayoutOrientationVertical)
        layout.setAlignment_(App.NSLayoutAttributeLeading)
        layout.setSpacing_(12)
        layout.setTranslatesAutoresizingMaskIntoConstraints_(False)
        content = self.window.contentView()
        content.addSubview_(layout)
        App.NSLayoutConstraint.activateConstraints_((
            layout.leadingAnchor().constraintEqualToAnchor_constant_(content.leadingAnchor(), 20),
            layout.trailingAnchor().constraintEqualToAnchor_constant_(content.trailingAnchor(), -20),
            layout.topAnchor().constraintEqualToAnchor_constant_(content.topAnchor(), 20),
            layout.bottomAnchor().constraintEqualToAnchor_constant_(content.bottomAnchor(), -20),
            self.status.widthAnchor().constraintEqualToAnchor_(layout.widthAnchor()),
            scroll.widthAnchor().constraintEqualToAnchor_(layout.widthAnchor()),
            scroll.heightAnchor().constraintGreaterThanOrEqualToConstant_(185),
        ))
        self.window.makeKeyAndOrderFront_(None)

    @objc.python_method
    def button(self, title, action):
        return App.NSButton.buttonWithTitle_target_action_(title, self, action)

    @objc.python_method
    def show_files(self):
        self.import_row.setHidden_(False)
        self.roster_row.setHidden_(False)

    def showFiles_(self, _sender):
        self.show_files()
        if self.records is None and self.report != 'webrtc':
            self.report = 'files'
            self.output.setString_(
                'Choose the reports for one meeting. Enter the export time zone if '
                'the attendance CSV has local clock times. Use commas between expected names or emails.'
            )

    def toggleWatch_(self, _sender):
        if self.process is not None:
            self.stop_watch('Call Watch stopped. This session is available for comparison.')
            return
        helper = NSBundle.mainBundle().pathForAuxiliaryExecutable_('TCPNetworkWatch')
        try:
            process = subprocess.Popen(
                [helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True,
            ) if helper else None
        except OSError:
            process = None
        if process is None:
            self.status.setStringValue_('The bundled network monitor could not start.')
            return
        self.start_time = time.time()
        self.end_time = None
        self.signals.clear()
        self.discarded = 0
        self.last_path = None
        self.process = process
        self.report = 'watch'
        self.show_files()
        self.watch_button.setTitle_('Stop Live Call Watch')
        self.status.setStringValue_('Starting Live Call Watch…')
        self.render_watch()
        Thread(target=self.read_watch, args=(process,), name='Network path updates', daemon=True).start()

    @objc.python_method
    def read_watch(self, process):
        with process.stdout:
            for line in process.stdout:
                try:
                    event = json.loads(line)
                    stamp = float(event['timestamp'])
                    status = event['status']
                    interfaces = tuple(event['interfaces'])
                    if not math.isfinite(stamp) or not isinstance(status, str):
                        continue
                    if any(not isinstance(name, str) for name in interfaces):
                        continue
                except (ValueError, TypeError, KeyError):
                    continue
                AppHelper.callAfter(self.path_changed, process, stamp, status, interfaces)
        process.wait()
        AppHelper.callAfter(self.watch_ended, process)

    @objc.python_method
    def path_changed(self, process, stamp, status, interfaces):
        if process is not self.process:
            return
        summary = f'{status} · {", ".join(interfaces)}' if interfaces else status
        self.status.setStringValue_(summary)
        path = (status, interfaces)
        if self.last_path is not None and path != self.last_path:
            if len(self.signals) == self.signals.maxlen:
                self.discarded += 1
            self.signals.append(LocalSignal(max(stamp, self.start_time), 'macOS network path', summary))
        self.last_path = path
        if self.report == 'watch':
            self.render_watch()
        elif self.report == 'meeting':
            self.compareMeeting_(None)

    @objc.python_method
    def render_watch(self):
        lines = [
            f'{datetime.fromtimestamp(signal.timestamp, timezone.utc):%H:%M:%S} UTC · {signal.message}'
            for signal in self.signals
        ]
        self.output.setString_('\n'.join(lines) or 'Connection changes during this session will appear here.')

    @objc.python_method
    def stop_watch(self, message):
        process, self.process = self.process, None
        if process is None:
            return
        self.end_time = time.time()
        process.stdin.close()
        self.watch_button.setTitle_('Start Live Call Watch')
        self.status.setStringValue_(message)
        if self.report == 'meeting':
            self.compareMeeting_(None)

    @objc.python_method
    def watch_ended(self, process):
        if process is self.process:
            self.stop_watch('The network monitor ended. You can start a new watch.')

    @objc.python_method
    def open_files(self, title, multiple):
        panel = App.NSOpenPanel.openPanel()
        panel.setTitle_(title)
        panel.setCanChooseFiles_(True)
        panel.setCanChooseDirectories_(False)
        panel.setAllowsMultipleSelection_(multiple)
        if panel.runModal() != App.NSModalResponseOK:
            return []
        return [Path(url.path()) for url in panel.URLs()]

    def importMeeting_(self, _sender):
        paths = self.open_files('Choose meeting records for one meeting', True)
        if not paths:
            return
        if any(path.suffix.lower() not in {'.csv', '.tsv', '.json'} for path in paths):
            self.status.setStringValue_('Choose a CSV, TSV, or JSON meeting record.')
            return
        try:
            records = read_meeting_records(paths, str(self.zone.stringValue()))
        except (ValueError, OSError, RecursionError) as error:
            self.status.setStringValue_(f'Meeting records could not be opened. {error}')
            return
        self.records = records
        self.compare_button.setEnabled_(True)
        self.status.setStringValue_('Meeting records opened.')
        self.compareMeeting_(None)

    def compareMeeting_(self, _sender):
        if self.records is None:
            return
        end = time.time() if self.process is not None else self.end_time
        watch = WatchHistory(self.start_time, end, tuple(self.signals), self.discarded)
        self.report = 'meeting'
        self.output.setString_(describe_meeting(
            self.records, watch, roster(str(self.participants.stringValue())),
            roster(str(self.controls.stringValue())),
            timing_note='Call Watch timestamps network path updates as they arrive from macOS.',
        ))

    def importWebRTC_(self, _sender):
        paths = self.open_files('Choose a saved WebRTC diagnostic', False)
        if not paths:
            return
        try:
            report = read_webrtc_report(paths[0])
        except (ValueError, OSError, RecursionError) as error:
            self.status.setStringValue_(f'WebRTC diagnostic could not be opened. {error}')
            return
        self.report = 'webrtc'
        self.status.setStringValue_('WebRTC diagnostic opened.')
        self.output.setString_(report)


class TCPDelegate(NSObject):
    def applicationDidFinishLaunching_(self, _notification):
        self.controller = TCPWindow.alloc().init()
        self.controller.configure()
        App.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)

    def applicationShouldTerminateAfterLastWindowClosed_(self, _application):
        return True

    def applicationWillTerminate_(self, _notification):
        self.controller.stop_watch('Call Watch stopped.')

    def showPrivacy_(self, _sender):
        App.NSWorkspace.sharedWorkspace().openURL_(NSURL.URLWithString_(PRIVACY_URL))

    def showSupport_(self, _sender):
        App.NSWorkspace.sharedWorkspace().openURL_(NSURL.URLWithString_(SUPPORT_URL))


def main():
    app = App.NSApplication.sharedApplication()
    app.setActivationPolicy_(App.NSApplicationActivationPolicyRegular)
    delegate = TCPDelegate.alloc().init()
    app.setDelegate_(delegate)

    menu_bar = App.NSMenu.alloc().init()
    entry = App.NSMenuItem.alloc().init()
    menu_bar.addItem_(entry)
    menu = App.NSMenu.alloc().initWithTitle_('TCP')
    for title, selector in (('Privacy Policy', 'showPrivacy:'), ('Support', 'showSupport:')):
        item = App.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(title, selector, '')
        item.setTarget_(delegate)
        menu.addItem_(item)
    menu.addItem_(App.NSMenuItem.separatorItem())
    menu.addItem_(App.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_('Quit TCP', 'terminate:', 'q'))
    entry.setSubmenu_(menu)
    app.setMainMenu_(menu_bar)
    AppHelper.runEventLoop()


if __name__ == '__main__':
    main()
