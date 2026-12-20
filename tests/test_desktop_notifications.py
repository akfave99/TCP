import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("desktop_notifications", Path(__file__).resolve().parent.parent / "desktop/notifications.py")
mod = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(mod)


def test_only_new_complete_warning_records_not_history(tmp_path):
    path = tmp_path / "alerts.jsonl"
    path.write_text('{"severity":"alert"}\n')
    tail = mod.AlertTail(path)
    assert tail.poll() == []
    with path.open("a") as f:
        f.write('{"severity":"warn"')
    assert tail.poll() == []
    with path.open("a") as f:
        f.write('}\n{"severity":"info"}\n')
    assert [x["severity"] for x in tail.poll()] == ["warn"]
    path.write_text('{"severity":"alert","new":true}\n')
    assert tail.poll()[0]["new"] is True
