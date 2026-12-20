from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from snitch_helper import traffic_events


def test_traffic_csv_uses_interval_time_and_executable(tmp_path):
    path = tmp_path / "traffic.csv"
    path.write_text('date,connectingExecutable,parentAppExecutable,denyCount\n2026-05-31T12:00:00Z,/Applications/Example.app/Contents/MacOS/Example,/Applications/Example.app/Contents/MacOS/Example,1\n')
    events = traffic_events(path)
    assert len(events) == 1
    assert events[0].process_name == "Example"
    assert events[0].time.isoformat() == "2026-05-31T12:00:00+00:00"


def test_traffic_csv_rejects_wrong_schema(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text('not,a,traffic,log\n')
    with pytest.raises(ValueError, match="missing required columns"):
        traffic_events(path)
