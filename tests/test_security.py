import json
import os
import stat
import sys

import pytest

import security

POSIX_MODES = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")


@pytest.fixture(autouse=True)
def setup_security(monkeypatch, tmp_path):
    """Set up security module for tests."""
    # Set environment variables
    monkeypatch.setenv("SECURITYWIZARD_ALLOWED_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("SECURITYWIZARD_BACKUP_DIR", str(tmp_path))
    monkeypatch.setenv("SECURITYWIZARD_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("SECURITYWIZARD_READONLY", "0")

    # Initialize security
    security.init()

    # Reset rate limits
    security._rate_limits = {
        "login": {},
        "apply": {},
        "rollback": {},
    }

    yield


def test_validate_remediation_id():
    """Test remediation ID validation."""
    assert security.validate_remediation_id("ssh_permit_root_login") is True
    assert security.validate_remediation_id("ufw_baseline") is True
    assert security.validate_remediation_id("NET-001") is False
    assert security.validate_remediation_id("x") is False
    assert security.validate_remediation_id("../etc/passwd") is False
    assert security.validate_remediation_id("ssh permit") is False
    assert security.validate_remediation_id("") is False


def test_validate_snapshot_id():
    """Snapshot ids are exactly what the remediator creates: timestamp + remediation id."""
    import remediator

    assert security.validate_snapshot_id(remediator._snap_id("ssh_permit_root_login")) is True
    assert security.validate_snapshot_id("20261121T093000_ufw_baseline") is True
    assert security.validate_snapshot_id("SNAP-abc12345") is False
    assert security.validate_snapshot_id("20261121T093000_") is False
    assert security.validate_snapshot_id("20261121T093000_../etc") is False
    assert security.validate_snapshot_id("../20261121T093000_ufw_baseline") is False
    assert security.validate_snapshot_id("20261121_ufw_baseline") is False
    assert security.validate_snapshot_id("") is False


def test_check_origin_allowed_no_origin():
    """Test origin check with no Origin/Referer header."""

    class MockRequest:
        headers = {}

    assert security.check_origin_allowed(MockRequest()) is True


def test_check_origin_allowed_matching_origin():
    """Test origin check with matching Origin header."""

    class MockRequest:
        headers = {"origin": "http://localhost"}

    assert security.check_origin_allowed(MockRequest()) is True


def test_check_origin_allowed_mismatching_origin():
    """Test origin check with mismatching Origin header."""

    class MockRequest:
        headers = {"origin": "http://evil.com"}

    assert security.check_origin_allowed(MockRequest()) is False


def test_check_origin_allowed_matching_origin_with_a_non_default_port():
    """Regression (SW-23): ALLOWED_HOSTS is configured without a port, and auth.check_host_allowed()
    already strips the port from the Host header for the same reason -- check_origin_allowed() must apply
    the same normalization, or every request on a non-default port is rejected as a different host."""

    class MockRequest:
        headers = {"origin": "http://localhost:8443"}

    assert security.check_origin_allowed(MockRequest()) is True


def test_check_origin_allowed_matching_referer():
    """Test origin check with matching Referer header."""

    class MockRequest:
        headers = {"referer": "http://127.0.0.1/page"}

    assert security.check_origin_allowed(MockRequest()) is True


def test_check_rate_limit_allows_first_request():
    """Test rate limit allows first request."""
    assert security.check_rate_limit("login", "127.0.0.1") is True


def test_check_rate_limit_blocks_excessive_requests():
    """Test rate limit blocks excessive requests."""
    # Make 5 requests (limit is 5)
    for i in range(5):
        assert security.check_rate_limit("login", "127.0.0.1") is True

    # 6th request should be blocked
    assert security.check_rate_limit("login", "127.0.0.1") is False


def test_check_rate_limit_different_ips():
    """Test rate limit works independently per IP."""
    # Use up limit for first IP
    for i in range(5):
        security.check_rate_limit("login", "127.0.0.1")

    # Different IP should still be allowed
    assert security.check_rate_limit("login", "192.168.1.1") is True


def test_audit_log_writes_entry(tmp_path):
    """Test audit log writes JSON lines."""
    security.audit_log("login", "127.0.0.1", result="success")

    with open(tmp_path / "audit.log", "r") as f:
        line = f.readline().strip()

    entry = json.loads(line)
    assert entry["action"] == "login"
    assert entry["client"] == "127.0.0.1"
    assert entry["result"] == "success"
    assert "timestamp" in entry


def test_audit_log_filters_secrets(tmp_path):
    """Test audit log filters out secrets."""
    security.audit_log("login", "127.0.0.1", password="secret123", result="success")

    with open(tmp_path / "audit.log", "r") as f:
        line = f.readline().strip()

    entry = json.loads(line)
    assert "password" not in entry
    assert entry["result"] == "success"


@POSIX_MODES
def test_audit_log_and_its_directory_are_private_under_a_permissive_umask(tmp_path):
    """Regression (SW-09): the audit log's directory was never created with an enforced mode, and the file
    was opened with plain open(path, "a") -- under the common umask 022 both ended up world-readable/listable
    (0755/0644) rather than owner-only, and a foreground or custom-path run may be the first thing to ever
    create that directory."""
    old_umask = os.umask(0o022)
    try:
        security.init()  # re-run with the permissive umask active, as a foreground/custom-path start would
        security.audit_log("login", "127.0.0.1", result="success")
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "audit.log").stat().st_mode) == 0o600


def test_is_readoff_mode(monkeypatch):
    """Test read-only mode detection."""
    monkeypatch.setenv("SECURITYWIZARD_READONLY", "1")
    assert security.is_readonly() is True

    monkeypatch.setenv("SECURITYWIZARD_READONLY", "0")
    assert security.is_readonly() is False


def test_get_security_headers():
    """Test security headers are returned."""
    headers = security.get_security_headers()
    assert headers["Content-Security-Policy"] == "default-src 'self'"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"


def test_get_cache_headers():
    """Test cache headers are returned."""
    headers = security.get_cache_headers()
    assert headers["Cache-Control"] == "no-store"
