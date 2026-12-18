"""Regression tests for the HTTP routes (previously broken: request model used as the HTTP request,
shadowed /api/scan/status route, blocking scan start and scans never stored in the history)."""

import threading
import time

import pytest
from fastapi.testclient import TestClient

import auth
import main
import remediator
import scanner
import security

CSRF = {"X-Requested-With": "SecurityWizard"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SECURITYWIZARD_AUTH", "0")
    auth.reset_for_tests()
    for bucket in security._rate_limits.values():
        bucket.clear()
    main._scan_state.update(status="idle", job_id=None, scan_id=None, result=None, error=None)
    with TestClient(main.app, base_url="http://127.0.0.1:8443") as test_client:
        yield test_client
    auth.reset_for_tests()


def test_health_is_ok_by_default(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200 and resp.json()["status"] == "ok"


def test_health_reports_degraded_when_startup_could_not_rearm_a_safety_timer(monkeypatch):
    """Regression (SW-25): a startup failure to re-arm a pending change's safety timer was logged and
    then silently continued past -- /api/health always said "ok" regardless, with no way to tell."""
    monkeypatch.setenv("SECURITYWIZARD_AUTH", "0")

    def boom():
        raise RuntimeError("could not read the backup directory")

    monkeypatch.setattr(remediator, "recover_deadman", boom)
    main._startup_degraded = False
    with TestClient(main.app, base_url="http://127.0.0.1:8443") as test_client:
        resp = test_client.get("/api/health")
        assert resp.status_code == 503
        assert resp.json()["status"] == "degraded"
        assert "could not read the backup directory" not in resp.text  # no sensitive detail over the API
    main._startup_degraded = False


def _fake_scan(progress_cb=None):
    if progress_cb:
        progress_cb(1, 1, "network")
    return {
        "checks": [{"id": "ufw_baseline", "status": "PASS"}],
        "score": 100,
        "counts": {},
        "started": "x",
        "finished": "y",
    }


def _wait_finished(client, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        state = client.get("/api/scan/status").json()
        if state["status"] == "finished":
            return state
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_scan_status_route_is_not_shadowed_by_job_id_route(client):
    resp = client.get("/api/scan/status")
    assert resp.status_code == 200
    assert resp.json()["status"] in ("idle", "running", "finished")


def test_scan_start_returns_immediately_and_is_saved_in_history(client, monkeypatch):
    release = threading.Event()

    def slow_scan(progress_cb=None):
        release.wait(5)
        return _fake_scan(progress_cb)

    monkeypatch.setattr(scanner, "run_full_scan", slow_scan)
    started = time.time()
    resp = client.post("/api/scan", json={}, headers=CSRF)
    assert resp.status_code == 200 and "job_id" in resp.json()
    assert time.time() - started < 2  # did not wait for the scan
    assert client.get("/api/scan/status").json()["status"] == "running"
    # a second request while running does not start another scan
    assert client.post("/api/scan", json={}, headers=CSRF).json().get("already_running") is True
    release.set()
    state = _wait_finished(client)
    assert state["error"] is None and state["scan_id"]
    scans = client.get("/api/history").json()["scans"]
    assert [item["scan_id"] for item in scans] == [state["scan_id"]]
    assert scans[0]["score"] == 100
    assert client.get("/api/history/" + state["scan_id"]).status_code == 200
    export = client.get("/api/export", params={"fmt": "markdown", "scan_id": state["scan_id"]})
    assert export.status_code == 200 and "100/100" in export.json()["markdown"]


def test_failed_scan_is_reported(client, monkeypatch):
    def broken(progress_cb=None):
        raise RuntimeError("boom")

    monkeypatch.setattr(scanner, "run_full_scan", broken)
    client.post("/api/scan", json={}, headers=CSRF)
    state = _wait_finished(client)
    assert "boom" in state["error"]


def test_dry_run_works_and_is_audited(client, monkeypatch):
    monkeypatch.setattr(remediator, "preview", lambda rid: {"remediation_id": rid, "ok": True})
    resp = client.post("/api/dry-run", json={"remediation_id": "ufw_baseline"}, headers=CSRF)
    assert resp.status_code == 200
    assert resp.json()["remediation_id"] == "ufw_baseline"


def test_remediate_validates_id_and_honours_readonly(client, monkeypatch):
    monkeypatch.setattr(remediator, "apply", lambda rid, confirm: {"applied": rid, "confirm": confirm})
    bad = client.post("/api/remediate", json={"remediation_id": "Not Valid!", "confirm": True}, headers=CSRF)
    assert bad.status_code == 422
    good = client.post("/api/remediate", json={"remediation_id": "ufw_baseline", "confirm": True}, headers=CSRF)
    assert good.status_code == 200 and good.json()["applied"] == "ufw_baseline"
    monkeypatch.setenv("SECURITYWIZARD_READONLY", "1")
    blocked = client.post("/api/remediate", json={"remediation_id": "ufw_baseline", "confirm": True}, headers=CSRF)
    assert blocked.status_code == 403


def test_rollback_validates_id(client, monkeypatch):
    monkeypatch.setattr(remediator, "rollback", lambda sid: {"rolled_back": sid})
    assert client.post("/api/rollback", json={"snapshot_id": "bad id"}, headers=CSRF).status_code == 422
    ok = client.post("/api/rollback", json={"snapshot_id": "20261121T093000_ufw_baseline"}, headers=CSRF)
    assert ok.status_code == 200


def test_a_failed_apply_is_audited_as_failed_not_success(client, monkeypatch):
    """Regression (SW-13): the apply route hardcoded result="success" in the audit log regardless of what
    apply() actually returned, so a failed remediation (ok: False) was still recorded as a success."""
    monkeypatch.setattr(remediator, "apply", lambda rid, confirm: {"ok": False, "message": "boom"})
    logged = []
    monkeypatch.setattr(security, "audit_log", lambda *args, **kwargs: logged.append(kwargs))
    resp = client.post("/api/remediate", json={"remediation_id": "ufw_baseline", "confirm": True}, headers=CSRF)
    assert resp.status_code == 200 and resp.json()["ok"] is False
    assert logged[-1]["result"] == "failed"


def test_a_successful_apply_is_audited_as_success(client, monkeypatch):
    monkeypatch.setattr(remediator, "apply", lambda rid, confirm: {"ok": True, "message": "applied"})
    logged = []
    monkeypatch.setattr(security, "audit_log", lambda *args, **kwargs: logged.append(kwargs))
    client.post("/api/remediate", json={"remediation_id": "ufw_baseline", "confirm": True}, headers=CSRF)
    assert logged[-1]["result"] == "success"


def test_a_failed_rollback_is_audited_as_failed_not_success(client, monkeypatch):
    monkeypatch.setattr(remediator, "rollback", lambda sid: {"ok": False, "message": "recovery required"})
    logged = []
    monkeypatch.setattr(security, "audit_log", lambda *args, **kwargs: logged.append(kwargs))
    client.post("/api/rollback", json={"snapshot_id": "20261121T093000_ufw_baseline"}, headers=CSRF)
    assert logged[-1]["result"] == "failed"


def test_a_blocked_dry_run_is_audited_as_blocked_not_success(client, monkeypatch):
    monkeypatch.setattr(remediator, "preview", lambda rid: {"blocked": True, "blocked_reason": "nope"})
    logged = []
    monkeypatch.setattr(security, "audit_log", lambda *args, **kwargs: logged.append(kwargs))
    client.post("/api/dry-run", json={"remediation_id": "ufw_baseline"}, headers=CSRF)
    assert logged[-1]["result"] == "blocked"


def test_post_requires_csrf_header_and_known_host(client):
    assert client.post("/api/dry-run", json={"remediation_id": "ufw_baseline"}).status_code == 403
    assert client.get("/api/status", headers={"Host": "evil.example"}).status_code == 403


def test_security_headers_present(client):
    resp = client.get("/api/status")
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Cache-Control"] == "no-store"


def test_deadman_confirm_endpoint(client, monkeypatch):
    calls = []
    monkeypatch.setattr(main.deadman, "confirm", lambda token, bdir: calls.append(token) or True)
    assert client.post("/api/deadman/confirm", json={"token": "bad"}, headers=CSRF).status_code == 422
    ok = client.post("/api/deadman/confirm", json={"token": "DM-ssh_permit_root_login"}, headers=CSRF)
    assert ok.status_code == 200 and ok.json() == {"ok": True} and calls == ["DM-ssh_permit_root_login"]
    assert client.get("/api/deadman").status_code == 200


def test_deadman_endpoint_reports_deadlines_not_just_bare_tokens(client, monkeypatch):
    """Regression (SW-27): GET /api/deadman returned bare tokens with no deadline, so a client that
    reloads (or opens a second tab) had no server-truth it could use to rebuild the countdown and show a
    persistent pending-change banner."""
    monkeypatch.setattr(main.deadman, "pending", lambda bdir: ["DM-ssh_permit_root_login"])
    monkeypatch.setattr(
        main.deadman,
        "get_state",
        lambda bdir: {"DM-ssh_permit_root_login": {"armed": True, "deadline": 1234.5}, "DM-stale": {"deadline": 1.0}},
    )
    resp = client.get("/api/deadman")
    assert resp.json() == {"pending": [{"token": "DM-ssh_permit_root_login", "deadline": 1234.5}]}
