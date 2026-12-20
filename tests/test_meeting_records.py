from datetime import datetime
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'desktop'))
from meeting_records import (
    LocalSignal, MeetingImportError, WatchHistory, describe_meeting, read_meeting_records,
)


def test_teams_csv_prefers_detailed_intervals_and_keeps_roles_untimed(tmp_path):
    source = tmp_path / 'attendance.csv'
    source.write_text(
        '1. Summary\nMeeting title,Example meeting\n'
        '2. Participants\nName,First Join,Last Leave,In-Meeting Duration,Email,Participant ID (UPN),Role\n'
        'Guest,"12/18/2026, 2:30:00 PM","12/18/2026, 2:34:00 PM",4m,guest@example.com,,Presenter\n'
        'Organizer,"12/18/2026, 2:30:00 PM","12/18/2026, 2:35:00 PM",5m,,owner@example.com,Organizer\n'
        '3. In-Meeting Activities\nName,Join Time,Leave Time,Duration,Email,Role\n'
        'Guest,"12/18/2026, 2:30:00 PM","12/18/2026, 2:31:00 PM",1m,guest@example.com,Presenter\n'
        'Guest,"12/18/2026, 2:33:00 PM","12/18/2026, 2:34:00 PM",1m,guest@example.com,Presenter\n'
        '4. Other data\nUnrelated metadata,no date\n', encoding='utf-16',
    )
    records = read_meeting_records([source], 'America/Chicago')
    assert len(records.events) == 6
    assert sum(event.kind == 'join' and event.participant.name == 'Guest' for event in records.events) == 2
    assert len(records.roles) == 2
    assert records.skipped_times == 0
    output = describe_meeting(records, WatchHistory(None, None, ()), 'owner@example.com', 'owner@example.com')
    assert '6 timed events · 2 to review' in output
    assert 'No timed role changes were imported' in output
    assert '2 reported · 1 to review · Assignment times unknown' in output
    assert 'Review · Guest <guest@example.com> · presenter' in output
    assert 'Reported · Organizer <owner@example.com> · organizer' in output
    assert '2026-12-18T20:33:00+00:00' in output


def test_timed_role_changes_align_with_local_flags_and_check_roster(tmp_path):
    source = tmp_path / 'events.csv'
    source.write_text(
        'timestamp,event,name,email,meeting_id,previous_role,new_role\n'
        '2026-12-18T20:30:00Z,role_changed,Guest,guest@example.com,m1,attendee,presenter\n'
        '2026-12-18T20:31:00Z,role_changed,Co,co@example.com,m1,presenter,co-organizer\n'
        '2026-12-18T20:31:00Z,role_changed,Claim,claim@example.com,m1,attendee,organizer\n'
        '2026-12-18T20:32:00Z,role_changed,Guest,guest@example.com,m1,presenter,attendee\n'
        '2026-12-18T20:40:00Z,join,Guest,guest@example.com,m1,,\n'
    )
    records = read_meeting_records([source])
    when = datetime.fromisoformat('2026-12-18T20:30:00+00:00').timestamp()
    watch = WatchHistory(when - 60, when + 125, (
        LocalSignal(when + 9, 'Micro Snitch', 'Mic active'),
        LocalSignal(when - 61, 'Wireshark', 'Before session'),
    ))
    output = describe_meeting(records, watch, 'Guest', 'co@example.com')
    assert '4 timed events · 2 to review' in output
    assert 'Review: Role changed from attendee to presenter' in output
    assert 'Recorded: Role changed from presenter to co-organizer' in output
    assert 'Recorded: Role changed from presenter to attendee' in output
    assert '1 role-change records lacked a supported explicit role transition' in output
    assert '(+9s) · Micro Snitch · Mic active' in output
    assert 'Before session' not in output
    assert 'display name matches; identity needs review' in output
    assert 'Outside the retained Call Watch session' in output
    source.write_text(source.read_text().replace('guest@example.com,m1,,', 'guest@example.com,m2,,'))
    with pytest.raises(MeetingImportError, match='different meetings'):
        read_meeting_records([source])


@pytest.mark.parametrize('field', ['attendanceRecords', 'value'])
def test_graph_roles_are_untimed_and_only_local_results_are_used(tmp_path, field):
    path = tmp_path / 'graph.json'
    path.write_text(json.dumps({
        field: [{
            'identity': {'displayName': 'Guest'}, 'emailAddress': 'guest@example.com', 'role': 'Presenter',
            'attendanceIntervals': [{'joinDateTime': '2026-12-18T20:00:00Z',
                                     'leaveDateTime': '2026-12-18T21:00:00Z'}],
        }],
        '@odata.nextLink': 'https://example.invalid/next',
    }))
    records = read_meeting_records([path])
    assert [event.kind for event in records.events] == ['join', 'leave']
    assert records.roles[0].role == 'presenter'
    assert records.partial
    assert 'references another page' in describe_meeting(records, WatchHistory(None, None, ()), '', '')


def test_requires_offset_for_ambiguous_teams_clock_times(tmp_path):
    path = tmp_path / 'attendance.csv'
    path.write_text(
        'Name,Join Time,Email\n'
        'Guest,11/01/2026 1:15:00 AM,guest@example.com\n'
        'Guest,2026-11-01T01:15:00-05:00,guest@example.com\n'
        'Guest,11/01/2026 2:15:00 AM,guest@example.com\n'
    )
    assert read_meeting_records([path]).skipped_times == 2
    records = read_meeting_records([path], 'America/Chicago')
    assert records.skipped_times == 1
    assert len(records.events) == 2


def test_zoom_csv_uses_admitted_rows_and_preserves_same_minute_rejoins(tmp_path):
    path = tmp_path / 'participants.csv'
    path.write_text(
        'Meeting Details\nMeeting ID,Topic,Start Time,End Time,User Email,Duration (Minutes),Participants\n'
        '12345678901,Example,12/18/2026 14:30,12/18/2026 14:37,owner@example.com,7,3\n'
        '\nParticipant Details\nName (Original Name),User Email,Join Time,Leave Time,Duration (Minutes),Guest,In Waiting Room\n'
        'Guest,guest@example.com,12/18/2026 14:29,12/18/2026 14:30,1,Yes,Yes\n'
        'Guest,guest@example.com,12/18/2026 14:30,12/18/2026 14:30,1,Yes,No\n'
        'Guest,guest@example.com,12/18/2026 14:30,12/18/2026 14:30,1,Yes,No\n'
        'Waiting only,,12/18/2026 14:31,12/18/2026 14:33,2,Yes,Yes\n'
        'Missing status,,12/18/2026 14:32,12/18/2026 14:34,2,Yes,\n'
    )
    assert read_meeting_records([path]).skipped_times == 4
    records = read_meeting_records([path], 'America/Chicago')
    assert [event.kind for event in records.events] == ['join', 'leave', 'join', 'leave']
    assert all(event.meeting_id == '12345678901' and event.minute_precision for event in records.events)
    assert records.waiting_room == 2
    assert records.unknown_waiting_room == 1
    assert not records.roles
    when = records.events[0].timestamp
    watch = WatchHistory(when + 10, when + 200, (
        LocalSignal(when + 135, 'Wireshark', 'Capture resumed'),
        LocalSignal(when + 190, 'Wireshark', 'Outside the comparison window'),
    ))
    output = describe_meeting(records, watch, 'owner@example.com', '')
    assert '2026-12-18T20:30+00:00 · Zoom Participants CSV · Review: Participant joined' in output
    assert '(+75s to +135s) · Wireshark · Capture resumed' in output
    assert '2 Zoom waiting-room records were excluded' in output
    assert '1 Zoom participant rows lacked a clear waiting-room status' in output
    assert 'No timed role changes were imported' in output
    assert 'Outside the comparison window' not in output
    assert 'Waiting only' not in output


def _zoom_event(kind, *, instance='zoom-instance-1', **participant):
    return {
        'event': f'meeting.participant_{kind}',
        'event_ts': 1797625800000,
        'payload': {'object': {'id': '12345678901', 'uuid': instance, 'participant': {
            'user_name': 'Guest', 'email': 'guest@example.com', 'participant_uuid': 'participant-1',
            **participant,
        }}},
    }


def test_zoom_webhooks_require_explicit_timed_role_changes(tmp_path):
    path = tmp_path / 'zoom-events.json'
    path.write_text(json.dumps([
        _zoom_event('joined_waiting_room', join_time='2026-12-18T20:30:00Z'),
        _zoom_event('joined', join_time='2026-12-18T20:30:15Z'),
        _zoom_event('role_changed', date_time='2026-12-18T20:31:00Z', old_role='attendee', new_role='host'),
        _zoom_event('role_changed', date_time='2026-12-18T20:31:10Z', old_role='host', new_role='co-host'),
        _zoom_event('role_changed', date_time='2026-12-18T20:31:30Z', old_role='host', new_role='host'),
        _zoom_event('role_changed', date_time='2026-12-18T20:31:40Z', new_role='host'),
        _zoom_event('role_changed', old_role='attendee', new_role='host'),
        _zoom_event('left', leave_time='2026-12-18T20:32:00Z', leave_reason='Leave waiting room.'),
        _zoom_event('left', leave_time='2026-12-18T20:33:00Z'),
    ]))
    records = read_meeting_records([path])
    assert [event.kind for event in records.events] == ['join', 'role_changed', 'role_changed', 'leave']
    assert records.skipped_roles == 2
    assert records.skipped_times == 1
    assert records.waiting_room == 2
    when = records.events[1].timestamp
    watch = WatchHistory(when - 60, when + 150, (LocalSignal(when + 8, 'Micro Snitch', 'Mic active'),))
    output = describe_meeting(records, watch, 'guest@example.com', 'owner@example.com')
    assert 'Review: Role changed from attendee to host' in output
    assert 'Review: Role changed from host to co-host' in output
    assert '(+8s) · Micro Snitch · Mic active' in output
    assert '2026-12-18T20:32:00+00:00' not in output


def test_zoom_rejects_conflicting_meeting_ids_and_recurring_instances(tmp_path):
    path = tmp_path / 'role-change.json'
    role = _zoom_event('role_changed', date_time='2026-12-18T20:31:00Z', old_role='attendee', new_role='host')
    path.write_text(json.dumps(role))
    assert len(read_meeting_records([path]).events) == 1
    csv_path = tmp_path / 'participants.csv'
    csv_path.write_text(
        'Meeting ID,Topic,Start Time,End Time,Duration (Minutes),Participants\n'
        '12345678902,Example,12/18/2026 14:30,12/18/2026 14:37,7,0\n'
        'Name (Original Name),User Email,Join Time,Leave Time,In Waiting Room\n'
        'Waiting only,,12/18/2026 14:31,12/18/2026 14:33,Yes\n'
    )
    with pytest.raises(MeetingImportError, match='different meetings'):
        read_meeting_records([csv_path, path], 'America/Chicago')
    path.write_text(json.dumps([role, _zoom_event('joined_waiting_room', instance='zoom-instance-2')]))
    with pytest.raises(MeetingImportError, match='different meetings or meeting instances'):
        read_meeting_records([path])
