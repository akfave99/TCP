"""Compare locally imported Teams and Zoom records with retained Mac signals."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import csv
import io
import json
from pathlib import Path
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_FILES = 4
MAX_RECORDS = 10_000
REPORT_LIMIT = 150
NEARBY_SECONDS = 120
TEAMS_CONTROL_ROLES = {'organizer', 'co-organizer', 'presenter'}
TEAMS_CHANGEABLE_ROLES = {'co-organizer', 'presenter', 'attendee'}
ZOOM_CONTROL_ROLES = {'host', 'co-host'}
ZOOM_ROLES = ZOOM_CONTROL_ROLES | {'attendee'}
ZOOM_SUMMARY_HEADERS = {'meeting id', 'topic', 'start time', 'end time', 'participants'}
ZOOM_EVENTS = {
    'meeting.participant_joined': ('join', 'join_time'),
    'meeting.participant_left': ('leave', 'leave_time'),
    'meeting.participant_role_changed': ('role_changed', 'date_time'),
}
ZOOM_WAITING_EVENTS = {
    'meeting.participant_joined_waiting_room', 'meeting.participant_left_waiting_room',
    'meeting.participant_put_in_waiting_room', 'meeting.participant_jbh_waiting',
}
ZOOM_WAITING_LEAVE_REASONS = {'leave waiting room', 'removed by host from waiting room'}
ZOOM_CSV_SOURCE = 'Zoom Participants CSV'
ZOOM_WEBHOOK_SOURCE = 'Zoom meeting webhook'
REPORT_CLOCK = re.compile(r'\d{1,2}:\d{2}(:\d{2})?')
JOIN_HEADERS = ('join time', 'first join', 'first join time')
LEAVE_HEADERS = ('leave time', 'last leave', 'last leave time')


class MeetingImportError(ValueError):
    """A local report could not be aligned or interpreted."""


@dataclass(frozen=True, slots=True)
class Participant:
    name: str
    email: str

    @property
    def label(self):
        if self.name and self.email:
            return f'{self.name} <{self.email}>'
        return self.name or self.email or 'Unknown participant'

    @property
    def key(self):
        # Use this only to reconcile rows within one attendance export.
        return (self.email or self.name).casefold()


@dataclass(frozen=True, slots=True)
class MeetingEvent:
    timestamp: float
    kind: str
    participant: Participant
    source: str
    meeting_id: str = ''
    instance_id: str = ''
    previous_role: str = ''
    role: str = ''
    participant_id: str = ''
    minute_precision: bool = False


@dataclass(frozen=True, slots=True)
class ReportedRole:
    participant: Participant
    role: str
    source: str


@dataclass(frozen=True, slots=True)
class LocalSignal:
    timestamp: float
    source: str
    message: str


@dataclass(frozen=True, slots=True)
class WatchHistory:
    start: float | None
    end: float | None
    signals: tuple[LocalSignal, ...]
    discarded: int = 0


@dataclass(frozen=True, slots=True)
class MeetingRecords:
    events: tuple[MeetingEvent, ...]
    roles: tuple[ReportedRole, ...]
    skipped_times: int = 0
    skipped_roles: int = 0
    partial: bool = False
    waiting_room: int = 0
    unknown_waiting_room: int = 0


@dataclass(slots=True)
class _ImportedFile:
    provider: str
    events: list[MeetingEvent | None] = field(default_factory=list)
    roles: list[ReportedRole] = field(default_factory=list)
    skipped_roles: int = 0
    partial: bool = False
    waiting_room: int = 0
    unknown_waiting_room: int = 0
    meeting_ids: set[str] = field(default_factory=set)
    instance_ids: set[str] = field(default_factory=set)


def _text(value, limit=254):
    return ''.join(char for char in value if char.isprintable()).strip()[:limit] if isinstance(value, str) else ''


def _timestamp(value, zone: ZoneInfo | None) -> float | None:
    text = _text(value, 90)
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    if ':' not in text or not re.match(r'\d', text):
        return None
    try:
        date = datetime.fromisoformat(text)
    except ValueError:
        for form in ('%m/%d/%Y %I:%M:%S %p', '%m/%d/%Y, %I:%M:%S %p',
                     '%m/%d/%Y %H:%M:%S', '%m/%d/%Y %I:%M %p',
                     '%m/%d/%Y, %I:%M %p', '%m/%d/%Y %H:%M'):
            try:
                date = datetime.strptime(text, form)
                break
            except ValueError:
                pass
        else:
            return None
    try:
        if date.tzinfo is not None:
            epoch = date.timestamp()
            datetime.fromtimestamp(epoch, timezone.utc)
            return epoch
        if zone is None:
            return None
        # Reject repeated or nonexistent clock times instead of guessing a fold.
        first = date.replace(tzinfo=zone, fold=0)
        if first.utcoffset() != date.replace(tzinfo=zone, fold=1).utcoffset():
            return None
        epoch = first.timestamp()
        if datetime.fromtimestamp(epoch, zone).replace(tzinfo=None) == date:
            return epoch
    except (OverflowError, ValueError, OSError):
        return None
    return None


def _header(value: str) -> str:
    return re.sub(r'[^a-z0-9]+', ' ', value.casefold()).strip()


def _role(value) -> str:
    return _header(_text(value))


def _make_role(value) -> str:
    role = _role(value)
    return 'co-organizer' if role in ('coorganizer', 'co organizer') else role


def _make_event(stamp, zone, kind, person, source, meeting_id='', instance_id='',
                previous_role='', role='', participant_id=''):
    timestamp = _timestamp(stamp, zone)
    if timestamp is not None:
        clock = REPORT_CLOCK.search(stamp) if source == ZOOM_CSV_SOURCE else None
        return MeetingEvent(timestamp, kind, person, source, meeting_id, instance_id,
                            previous_role, role, participant_id, bool(clock and not clock[1]))
    return None


def _csv_records(text, zone, delimiter):
    headers = []
    schema = ''
    attendance = []
    roles = []
    events = []
    skipped_roles = 0
    for row in csv.reader(io.StringIO(text), delimiter=delimiter, strict=True):
        if not row or not any(cell.strip() for cell in row):
            continue
        normalized = [_header(cell) for cell in row]
        keys = set(normalized)
        if ZOOM_SUMMARY_HEADERS <= keys or _is_zoom_participant_header(keys):
            return _zoom_csv_records(text, zone, delimiter)
        if {'timestamp', 'event'} <= keys and keys & {'name', 'email'}:
            schema, headers = 'event', normalized
            continue
        if keys & set(JOIN_HEADERS) and keys & {'name', 'email', 'participant id upn'}:
            schema, headers = 'attendance', normalized
            continue
        # Teams exports start sections with a numbered heading. Clear the
        # active header so summary metadata and later sections aren't read as people.
        if re.fullmatch(r'\s*\d+\.\s+\D.*', row[0]) and not any(cell.strip() for cell in row[1:]):
            headers = []
            continue
        if not headers:
            continue
        values = {key: _text(value) for key, value in zip(headers, row)}
        name = values.get('name', '')
        email = values.get('email', '')
        upn = values.get('participant id upn', '')
        person = Participant(name, email or (upn if '@' in upn else ''))
        meeting_id, instance_id = values.get('meeting id', ''), values.get('instance id', '')
        if schema == 'event':
            kind = values.get('event', '').casefold()
            if kind not in ('join', 'leave', 'role_changed'):
                continue
            old = _make_role(values.get('previous role'))
            new = _make_role(values.get('new role'))
            if kind == 'role_changed' and (old not in TEAMS_CHANGEABLE_ROLES or
                                          new not in TEAMS_CHANGEABLE_ROLES or old == new):
                skipped_roles += 1
                continue
            events.append(_make_event(values.get('timestamp'), zone, kind, person,
                                      'Meeting event CSV', meeting_id, instance_id, old, new))
            continue
        role = _make_role(values.get('role'))
        if role in TEAMS_CONTROL_ROLES and person.key:
            roles.append(ReportedRole(person, role, 'Teams attendance CSV'))
        for kind, choices in (('join', JOIN_HEADERS), ('leave', LEAVE_HEADERS)):
            column = next((column for column in choices if column in values), None)
            if column is None:
                continue
            if kind == 'leave' and not values[column]:
                continue
            event = _make_event(values[column], zone, kind, person, 'Teams attendance CSV',
                                meeting_id, instance_id)
            summary = column.startswith(('first', 'last'))
            attendance.append((summary, person.key, kind, event))
    if not schema:
        raise MeetingImportError('Use an English Teams attendance CSV, Zoom Participants CSV, or Meeting event CSV.')
    # The detailed table preserves rejoins. Use a summary endpoint only when
    # the detailed table didn't provide a usable timestamp for that endpoint.
    detailed = {(key, kind) for summary, key, kind, event in attendance if not summary and key and event}
    events.extend(event for summary, key, kind, event in attendance
                  if not summary or (key, kind) not in detailed)
    return _ImportedFile('Teams', events, roles, skipped_roles)


def _is_zoom_participant_header(keys):
    return 'join time' in keys and (
        'name original name' in keys or
        ('name' in keys and bool(keys & {'user email', 'in waiting room'}))
    )


def _zoom_csv_records(text, zone, delimiter):
    result = _ImportedFile('Zoom')
    headers = []
    summary = found_participants = False
    meeting_id = ''
    for row in csv.reader(io.StringIO(text), delimiter=delimiter, strict=True):
        if not row or not any(cell.strip() for cell in row):
            continue
        normalized = [_header(cell) for cell in row]
        keys = set(normalized)
        if ZOOM_SUMMARY_HEADERS <= keys:
            headers, summary = normalized, True
            meeting_id = ''
            continue
        if _is_zoom_participant_header(keys):
            headers, summary, found_participants = normalized, False, True
            continue
        if not headers:
            continue
        values = {key: _text(value) for key, value in zip(headers, row)}
        if summary:
            candidate = values.get('meeting id', '').replace(' ', '')
            if candidate.isascii() and candidate.isdigit():
                meeting_id = candidate
                result.meeting_ids.add(meeting_id)
            headers = []
            continue
        waiting = values.get('in waiting room', '').casefold()
        if waiting == 'yes':
            result.waiting_room += 1
            continue
        if waiting != 'no':
            result.unknown_waiting_room += 1
            continue
        person = Participant(values.get('name original name') or values.get('name', ''),
                             values.get('user email') or values.get('email', ''))
        result.events.append(_make_event(values.get('join time'), zone, 'join', person,
                                         ZOOM_CSV_SOURCE, meeting_id))
        if values.get('leave time'):
            result.events.append(_make_event(values['leave time'], zone, 'leave', person,
                                             ZOOM_CSV_SOURCE, meeting_id))
    if not found_participants:
        raise MeetingImportError('Export the Zoom Participants CSV for one meeting with participant details.')
    return result


def _zoom_json_records(document):
    rows = document if isinstance(document, list) else [document]
    if len(rows) > MAX_RECORDS:
        raise MeetingImportError('Too many records. Choose smaller exports for one meeting.')
    result = _ImportedFile('Zoom')
    found_supported = False
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('event'), str):
            raise MeetingImportError('Use a saved Zoom meeting webhook object or an array of those objects.')
        event_name = row['event']
        if event_name not in ZOOM_EVENTS and event_name not in ZOOM_WAITING_EVENTS:
            continue
        found_supported = True
        payload = row.get('payload')
        meeting = payload.get('object') if isinstance(payload, dict) else None
        person_data = meeting.get('participant') if isinstance(meeting, dict) else None
        if not isinstance(person_data, dict):
            raise MeetingImportError('Zoom meeting webhook records need a payload.object.participant object.')
        raw_id = meeting.get('id')
        meeting_id = str(raw_id) if type(raw_id) is int and raw_id > 0 else _text(raw_id)
        instance_id = _text(meeting.get('uuid'))
        if meeting_id:
            result.meeting_ids.add(meeting_id)
        if instance_id:
            result.instance_ids.add(instance_id)
        leave_reason = _text(person_data.get('leave_reason')).casefold().rstrip('.')
        if event_name in ZOOM_WAITING_EVENTS or (
            event_name == 'meeting.participant_left' and leave_reason in ZOOM_WAITING_LEAVE_REASONS
        ):
            result.waiting_room += 1
            continue
        kind, time_field = ZOOM_EVENTS[event_name]
        old = new = ''
        if kind == 'role_changed':
            old = _text(person_data.get('old_role')).casefold()
            new = _text(person_data.get('new_role')).casefold()
            if old not in ZOOM_ROLES or new not in ZOOM_ROLES or old == new:
                result.skipped_roles += 1
                continue
        person = Participant(_text(person_data.get('user_name')), _text(person_data.get('email')))
        participant_id = _text(person_data.get('participant_uuid')) or _text(person_data.get('user_id'))
        result.events.append(_make_event(person_data.get(time_field), None, kind, person,
                                         ZOOM_WEBHOOK_SOURCE, meeting_id, instance_id, old, new, participant_id))
    if not found_supported:
        raise MeetingImportError('Use saved Zoom participant join, leave, or role-change meeting webhooks.')
    return result


def _graph_records(document):
    if not isinstance(document, dict):
        raise MeetingImportError('Use a Teams Graph attendance object or saved Zoom meeting webhooks.')
    expanded = document.get('attendanceRecords')
    rows = expanded if expanded is not None else document.get('value')
    if not isinstance(rows, list) or any(not isinstance(row, dict) or 'attendanceIntervals' not in row for row in rows):
        raise MeetingImportError('Graph JSON needs Teams attendance records with attendanceIntervals.')
    if any(not isinstance(row['attendanceIntervals'], list) for row in rows):
        raise MeetingImportError('Each Teams Graph attendanceIntervals field must be an array.')
    events, roles = [], []
    source = 'Teams Graph attendance'
    instance = _text(document.get('id')) if expanded is not None else ''
    for row in rows:
        identity = row.get('identity')
        name = identity.get('displayName') if isinstance(identity, dict) else ''
        person = Participant(_text(name), _text(row.get('emailAddress')))
        role = _make_role(row.get('role'))
        if role in TEAMS_CONTROL_ROLES and person.key:
            roles.append(ReportedRole(person, role, source))
        for interval in row['attendanceIntervals']:
            if not isinstance(interval, dict):
                continue
            for kind, field in (('join', 'joinDateTime'), ('leave', 'leaveDateTime')):
                if kind == 'leave' and not interval.get(field):
                    continue
                events.append(_make_event(interval.get(field), None, kind, person, source, instance_id=instance))
    partial = bool(document.get('@odata.nextLink') or document.get('attendanceRecords@odata.nextLink'))
    return _ImportedFile('Teams', events, roles, partial=partial)


def read_meeting_records(paths: list[Path], timezone_name: str = '') -> MeetingRecords:
    if not 1 <= len(paths) <= MAX_FILES:
        raise MeetingImportError(f'Choose up to {MAX_FILES} local files for one meeting.')
    try:
        zone = ZoneInfo(timezone_name.strip()) if timezone_name.strip() else None
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise MeetingImportError('Enter an IANA timezone such as America/Chicago or UTC.') from exc
    events, seen_events, roles = [], set(), {}
    providers, meeting_ids, instance_ids = set(), set(), set()
    skipped_times = skipped_roles = waiting_room = unknown_waiting_room = total = 0
    partial = False
    for path in dict.fromkeys(paths):
        with path.open('rb') as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise MeetingImportError('A record file is larger than 4 MiB. Export a single meeting.')
        text = data.decode('utf-16' if data.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig').strip()
        if not text:
            continue
        suffix = path.suffix.lower()
        if suffix == '.json':
            document = json.loads(text)
            if isinstance(document, list) or (isinstance(document, dict) and 'event' in document):
                imported = _zoom_json_records(document)
            else:
                imported = _graph_records(document)
        else:
            delimiter = '\t' if suffix == '.tsv' or '\t' in text.splitlines()[0] else ','
            try:
                imported = _csv_records(text, zone, delimiter)
            except csv.Error as exc:
                raise MeetingImportError('Could not read the CSV. Export a fresh copy of the meeting records.') from exc
        total += (len(imported.events) + len(imported.roles) + imported.skipped_roles +
                  imported.waiting_room + imported.unknown_waiting_room)
        if total > MAX_RECORDS:
            raise MeetingImportError('Too many records. Choose smaller exports for one meeting.')
        for event in imported.events:
            if event is None:
                skipped_times += 1
            elif event.source == ZOOM_CSV_SOURCE:
                # Rejoins in the same reported minute can produce identical CSV rows.
                events.append(event)
            elif event not in seen_events:
                events.append(event)
                seen_events.add(event)
        roles.update(dict.fromkeys(imported.roles))
        providers.add(imported.provider)
        meeting_ids.update(imported.meeting_ids)
        instance_ids.update(imported.instance_ids)
        skipped_roles += imported.skipped_roles
        waiting_room += imported.waiting_room
        unknown_waiting_room += imported.unknown_waiting_room
        partial |= imported.partial
    if len(providers) > 1:
        raise MeetingImportError('Choose records for one meeting from the same provider.')
    meeting_ids.update(event.meeting_id for event in events if event.meeting_id)
    instance_ids.update(event.instance_id for event in events if event.instance_id)
    if len(meeting_ids) > 1 or len(instance_ids) > 1:
        raise MeetingImportError('The selected files contain different meetings or meeting instances.')
    return MeetingRecords(tuple(sorted(events, key=lambda event: event.timestamp)), tuple(roles),
                          skipped_times, skipped_roles, partial, waiting_room, unknown_waiting_room)


def _utc(timestamp, timespec='seconds'):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec=timespec)


def _identity_set(content):
    return {stripped.casefold() for value in content.splitlines() if (stripped := value.strip())}


def _expectation(person, expected, review_without_list=False):
    if not person.email and not person.name:
        return 'unidentified participant', True
    if not expected:
        return 'no expected list supplied', review_without_list
    if person.email and person.email.casefold() in expected:
        return 'matches expected email or UPN', False
    if person.name and person.name.casefold() in expected:
        return 'display name matches; identity needs review', True
    return 'outside expected list', True


def describe_meeting(records: MeetingRecords, watch: WatchHistory,
                     expected_participants: str, expected_controls: str, *,
                     timing_note: str = 'Sampler and capture-status flags use the time Call Watch observed them.') -> str:
    participants = _identity_set(expected_participants)
    controls = _identity_set(expected_controls)
    checked = []
    for event in records.events:
        if event.kind == 'join':
            reason, flag = _expectation(event.participant, participants)
        elif event.kind == 'role_changed' and event.role in TEAMS_CONTROL_ROLES | ZOOM_CONTROL_ROLES:
            reason, flag = _expectation(event.participant, controls, review_without_list=True)
        else:
            reason, flag = '', False
        checked.append((event, reason, flag))
    reported = [(role, *_expectation(role.participant, controls)) for role in records.roles]
    event_flags = sum(flag for _, _, flag in checked)
    role_flags = sum(flag for _, _, flag in reported)
    lines = [f'{len(checked):,} timed events · {event_flags:,} to review · Times shown in UTC',
             f'Nearby Mac signals use a ±{NEARBY_SECONDS // 60}-minute window. Timing alone does not show cause.',
             timing_note]
    if records.skipped_times:
        lines.append(f'{records.skipped_times:,} timestamps were missing, unsupported, or ambiguous. Check the export timezone.')
    if records.skipped_roles:
        lines.append(f'{records.skipped_roles:,} role-change records lacked a supported explicit role transition.')
    if records.waiting_room:
        lines.append(f'{records.waiting_room:,} Zoom waiting-room records were excluded from the in-meeting timeline.')
    if records.unknown_waiting_room:
        lines.append(f'{records.unknown_waiting_room:,} Zoom participant rows lacked a clear waiting-room status. '
                     'Import a Participants CSV with the In Waiting Room column and Show unique users off.')
    if records.partial:
        lines.append('The Graph export references another page. Results cover the imported records only.')
    if not any(event.kind == 'role_changed' for event in records.events):
        lines.append('No timed role changes were imported. Attendance roles have no change timestamp.')
    attendance_sources = {event.source for event in records.events if event.kind in ('join', 'leave')}
    if {ZOOM_CSV_SOURCE, ZOOM_WEBHOOK_SOURCE} <= attendance_sources:
        lines.append('Zoom CSV and webhook records may describe the same join or leave.')
    if watch.start is None or watch.end is None:
        lines.append('No Call Watch session is retained. Imported evidence can still be reviewed independently.')
    else:
        lines.append(f'Call Watch session: {_utc(watch.start)} to {_utc(watch.end)}.')
        if watch.discarded:
            lines.append(f'{watch.discarded:,} older Mac signals were dropped from the in-memory window.')
    if reported:
        lines.append(f'\nAttendance roles · {len(reported):,} reported · {role_flags:,} to review · Assignment times unknown')
        if len(reported) > REPORT_LIMIT:
            lines.append(f'Showing up to {REPORT_LIMIT} roles, with flags first.')
        for item, reason, flag in sorted(reported, key=lambda item: not item[2])[:REPORT_LIMIT]:
            status = 'Review' if flag else 'Reported'
            lines.append(f'  {status} · {item.participant.label} · {item.role} · {item.source} · {reason}')
    if len(checked) > REPORT_LIMIT:
        lines.append(f'\nShowing up to {REPORT_LIMIT} timed events, with flags first.')
        checked = sorted(sorted(checked, key=lambda item: not item[2])[:REPORT_LIMIT],
                         key=lambda item: item[0].timestamp)
    for event, reason, flag in checked:
        kind = {'join': 'Participant joined', 'leave': 'Participant left'}.get(event.kind)
        if event.kind == 'role_changed':
            kind = f'Role changed from {event.previous_role} to {event.role}'
        prefix = 'Review' if flag else 'Recorded'
        detail = f' ({reason})' if reason else ''
        start = event.timestamp
        end = start + 60 if event.minute_precision else start
        stamp = _utc(start, 'minutes' if event.minute_precision else 'seconds')
        lines.append(f'\n{stamp} · {event.source} · {prefix}: {kind} · {event.participant.label}{detail}')
        if watch.start is None or watch.end is None:
            continue
        if end < watch.start or start > watch.end or (event.minute_precision and end == watch.start):
            lines.append('  Outside the retained Call Watch session.')
            continue
        nearby = sorted(
            (signal for signal in watch.signals if watch.start <= signal.timestamp <= watch.end
             and start - NEARBY_SECONDS <= signal.timestamp <= end + NEARBY_SECONDS),
            key=lambda signal: max(start - signal.timestamp, signal.timestamp - end, 0),
        )
        if not nearby:
            lines.append('  No retained Call Watch flag nearby.')
        for signal in nearby[:3]:
            latest = round(signal.timestamp - start)
            if event.minute_precision:
                earliest = round(signal.timestamp - end)
                offset = f'{earliest:+d}s to {latest:+d}s'
            else:
                offset = f'{latest:+d}s'
            lines.append(f'  {_utc(signal.timestamp)} ({offset}) · {signal.source} · {signal.message}')
        if len(nearby) > 3:
            lines.append(f'  {len(nearby) - 3} more nearby flags retained.')
    return '\n'.join(lines)
