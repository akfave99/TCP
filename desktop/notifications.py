"""Quiet notifications for newly appended TCP alert records."""
from __future__ import annotations

import json
import uuid
from pathlib import Path


class LogTail:
    """Return new complete lines from an append-only local log."""
    def __init__(self, path: Path):
        self.path = path
        self.inode = None
        self.offset = 0
        self.pending = b""
        self.started = False
        self.available = False
        self.discarding_partial = False

    def poll_lines(self) -> list[bytes]:
        try:
            with self.path.open("rb") as stream:
                stat = stream.fileno()
                import os
                info = os.fstat(stat)
                self.available = True
                ident = (info.st_dev, info.st_ino)
                if not self.started:
                    self.started = True; self.inode = ident; self.offset = info.st_size
                    return []
                if ident != self.inode or info.st_size < self.offset:
                    self.inode = ident; self.offset = 0; self.pending = b""
                    self.discarding_partial = False
                stream.seek(self.offset)
                chunk = stream.read(1024 * 1024)
                self.offset = stream.tell()
        except FileNotFoundError:
            self.available = False
            self.started = True
            return []
        except OSError:
            self.available = False
            return []
        if self.discarding_partial:
            _, separator, chunk = chunk.partition(b"\n")
            if not separator:
                return []
            self.discarding_partial = False
        data = self.pending + chunk
        parts = data.split(b"\n")
        self.pending = parts.pop()
        if len(self.pending) > 1024 * 1024:
            self.pending = b""
            self.discarding_partial = True
        return parts


class AlertTail(LogTail):
    def poll(self) -> list[dict]:
        result = []
        for line in self.poll_lines():
            try:
                record = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(record, dict) and str(record.get("severity", "")).lower() in {"warn", "alert"}:
                result.append(record)
        return result


class Notifications:
    def __init__(self):
        from Foundation import NSBundle
        self.center = None
        if NSBundle.mainBundle().bundleIdentifier() != "com.akfave99.tcp.desktop":
            return
        from UserNotifications import UNUserNotificationCenter, UNAuthorizationOptionAlert
        self.center = UNUserNotificationCenter.currentNotificationCenter()
        self.center.requestAuthorizationWithOptions_completionHandler_(UNAuthorizationOptionAlert, lambda granted, error: None)

    def send(self, count: int):
        if not self.center or count < 1:
            return
        from UserNotifications import UNMutableNotificationContent, UNNotificationRequest
        content = UNMutableNotificationContent.alloc().init()
        content.setTitle_("TCP")
        content.setBody_(f"{count} new warning or alert finding{'s' if count != 1 else ''}. Open TCP for details.")
        request = UNNotificationRequest.requestWithIdentifier_content_trigger_(str(uuid.uuid4()), content, None)
        self.center.addNotificationRequest_withCompletionHandler_(request, None)
