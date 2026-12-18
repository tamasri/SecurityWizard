import json
import os
import stat
import sys
import uuid
from typing import Any, Dict

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import history

POSIX_MODES = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")


def _make_result(scan_id: str, timestamp: str, checks: list, score_total: int = 80) -> Dict[str, Any]:
    return {
        "scan_id": scan_id,
        "timestamp": timestamp,
        "score": {"total": score_total, "pass": 5, "warning": 2, "critical": 1},
        "status_counts": {"PASS": 5, "WARNING": 2, "CRITICAL": 1},
        "checks": checks,
    }


def _check(cid: str, status: str, category: str = "network", title: str = "Check") -> Dict[str, Any]:
    return {
        "id": cid,
        "category": category,
        "title": title,
        "status": status,
        "what_it_checks": "test",
        "risk": "low",
        "command": "test",
        "current_value": "current",
        "recommended_value": "recommended",
        "details": [],
        "remediation_id": None,
        "manual_command": "",
    }


@pytest.fixture
def hist_dir(tmp_path, monkeypatch):
    backup = tmp_path / "backups"
    backup.mkdir()
    monkeypatch.setenv("SECURITYWIZARD_BACKUP_DIR", str(backup))
    return backup / "history"


def test_save_scan_creates_file(hist_dir):
    sid = str(uuid.uuid4())
    result = _make_result(sid, "2024-01-01T00:00:00+00:00", [_check("c1", "PASS")])
    returned = history.save_scan(result)
    assert returned == sid
    path = hist_dir / f"{sid}.json"
    assert path.is_file()
    with open(path, "r", encoding="utf-8") as f:
        loaded = json.load(f)
    assert loaded["scan_id"] == sid


@POSIX_MODES
def test_save_scan_is_private_under_a_permissive_umask(hist_dir):
    """Regression (SW-09): with the common umask 022, the history directory and each scan file used to end
    up 0755/0644 -- world-readable/listable -- rather than owner-only."""
    old_umask = os.umask(0o022)
    try:
        sid = str(uuid.uuid4())
        history.save_scan(_make_result(sid, "2024-01-01T00:00:00+00:00", []))
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(hist_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((hist_dir / f"{sid}.json").stat().st_mode) == 0o600


def test_save_scan_invalid_id_raises(hist_dir):
    with pytest.raises(ValueError):
        history.save_scan(_make_result("not-a-uuid", "2024-01-01T00:00:00+00:00", []))


def test_list_scans_sorted_newest_first(hist_dir):
    ids = [str(uuid.uuid4()) for _ in range(3)]
    timestamps = ["2024-01-01T00:00:00+00:00", "2024-01-02T00:00:00+00:00", "2024-01-03T00:00:00+00:00"]
    for sid, ts in zip(ids, timestamps):
        history.save_scan(_make_result(sid, ts, []))
    scans = history.list_scans()
    assert len(scans) == 3
    assert scans[0]["scan_id"] == ids[2]
    assert scans[1]["scan_id"] == ids[1]
    assert scans[2]["scan_id"] == ids[0]


def test_prune_keeps_the_newest_scan_by_finished_not_a_missing_timestamp_key(hist_dir, monkeypatch):
    """Regression (SW-19/R20): real scan results store "finished"/"started", not "timestamp" --
    _prune() read the wrong key, always got "", and fell back to directory-listing order. With retention
    forced down to 1, the chronologically newest scan must survive regardless of listdir() order."""
    monkeypatch.setattr(history, "HISTORY_KEEP", 1)
    old_id, new_id = str(uuid.uuid4()), str(uuid.uuid4())
    old_result = {"scan_id": old_id, "started": "2024-01-01T00:00:00+00:00", "finished": "2024-01-01T00:00:05+00:00"}
    new_result = {"scan_id": new_id, "started": "2024-06-01T00:00:00+00:00", "finished": "2024-06-01T00:00:05+00:00"}
    history.save_scan(new_result)  # written first, so a listdir()-order bug would keep this one
    history.save_scan(old_result)
    remaining = [f[:-5] for f in os.listdir(hist_dir) if f.endswith(".json")]
    assert remaining == [new_id]


def test_load_scan_found(hist_dir):
    sid = str(uuid.uuid4())
    result = _make_result(sid, "2024-01-01T00:00:00+00:00", [_check("c1", "PASS")])
    history.save_scan(result)
    loaded = history.load_scan(sid)
    assert loaded is not None
    assert loaded["scan_id"] == sid
    assert loaded["checks"][0]["id"] == "c1"


def test_load_scan_not_found(hist_dir):
    assert history.load_scan(str(uuid.uuid4())) is None


def test_load_scan_invalid_id(hist_dir):
    assert history.load_scan("bad-id") is None


def test_diff_scans_does_not_collide_same_rule_id_on_different_assets():
    """Regression (SW-19/R10): two checks sharing a rule ID for different assets (e.g. TLS-001 for two
    different hosts, distinguished only by title) must not collide into one entry -- or whichever one
    loses the collision has its own status transition silently dropped."""
    old = _make_result(
        "old",
        "2024-01-01T00:00:00+00:00",
        [
            _check("TLS-001", "CRITICAL", title="host-a.example.com:443 certificate"),
            _check("TLS-001", "PASS", title="host-b.example.com:443 certificate"),
        ],
    )
    new = _make_result(
        "new",
        "2024-01-02T00:00:00+00:00",
        [
            _check("TLS-001", "PASS", title="host-a.example.com:443 certificate"),
            _check("TLS-001", "PASS", title="host-b.example.com:443 certificate"),
        ],
    )
    diff = history.diff_scans(old, new)
    assert diff["changed"] == [{"check_id": "TLS-001", "old_status": "CRITICAL", "new_status": "PASS"}]


def test_diff_scans_new_findings():
    old = _make_result("old", "2024-01-01T00:00:00+00:00", [_check("c1", "PASS")], score_total=80)
    new = _make_result(
        "new", "2024-01-02T00:00:00+00:00", [_check("c1", "PASS"), _check("c2", "WARNING")], score_total=70
    )
    diff = history.diff_scans(old, new)
    assert diff["new_findings"] == ["c2"]
    assert diff["resolved"] == []
    assert diff["score_delta"] == -10


def test_diff_scans_resolved():
    old = _make_result(
        "old", "2024-01-01T00:00:00+00:00", [_check("c1", "PASS"), _check("c2", "CRITICAL")], score_total=70
    )
    new = _make_result("new", "2024-01-02T00:00:00+00:00", [_check("c1", "PASS")], score_total=85)
    diff = history.diff_scans(old, new)
    assert diff["new_findings"] == []
    assert diff["resolved"] == ["c2"]
    assert diff["score_delta"] == 15


def test_diff_scans_changed_status():
    old = _make_result("old", "2024-01-01T00:00:00+00:00", [_check("c1", "PASS")], score_total=90)
    new = _make_result("new", "2024-01-02T00:00:00+00:00", [_check("c1", "WARNING")], score_total=80)
    diff = history.diff_scans(old, new)
    assert diff["new_findings"] == []
    assert diff["resolved"] == []
    assert diff["changed"] == [{"check_id": "c1", "old_status": "PASS", "new_status": "WARNING"}]
    assert diff["score_delta"] == -10


def test_diff_scans_skipped_to_active():
    old = _make_result("old", "2024-01-01T00:00:00+00:00", [_check("c1", "SKIPPED")], score_total=50)
    new = _make_result("new", "2024-01-02T00:00:00+00:00", [_check("c1", "CRITICAL")], score_total=40)
    diff = history.diff_scans(old, new)
    assert diff["new_findings"] == ["c1"]
    assert diff["resolved"] == []
    assert diff["changed"] == [{"check_id": "c1", "old_status": "SKIPPED", "new_status": "CRITICAL"}]


def test_diff_scans_active_to_skipped():
    old = _make_result("old", "2024-01-01T00:00:00+00:00", [_check("c1", "CRITICAL")], score_total=40)
    new = _make_result("new", "2024-01-02T00:00:00+00:00", [_check("c1", "SKIPPED")], score_total=50)
    diff = history.diff_scans(old, new)
    assert diff["new_findings"] == []
    assert diff["resolved"] == ["c1"]
    assert diff["changed"] == [{"check_id": "c1", "old_status": "CRITICAL", "new_status": "SKIPPED"}]


def test_retention_keeps_last_50(hist_dir):
    for i in range(55):
        sid = str(uuid.uuid4())
        ts = f"2024-01-{(i % 28) + 1:02d}T{i % 24:02d}:00:00+00:00"
        history.save_scan(_make_result(sid, ts, []))
    files = list(hist_dir.glob("*.json"))
    assert len(files) == 50
