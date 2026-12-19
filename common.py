__version__ = "2.2.0"

import logging
import os
import subprocess
from dataclasses import dataclass
from typing import List, Optional

logger = logging.getLogger("securitywizard")

#: Short, human-readable highlights of the current release, shown in the dashboard's version popup.
#: Kept in sync with CHANGELOG.md's entry for __version__, but trimmed to the few lines worth surfacing in the UI.
CHANGELOG_SUMMARY: List[str] = [
    "The dashboard is English-only now; the Arabic interface and right-to-left layout were removed.",
    "Docker-socket allowlist can now match by image, not only by container name, for containers "
    "that get a random name each run.",
    "Resilience checks (Traefik/Nginx) recognize when a service isn't active before flagging it "
    "for missing rate limits or timeouts.",
    "Five more hardening fixes: sshd-config read failures, pentest target validation, login "
    "request size limits, and startup health reporting.",
    "CI now runs on every push and pull request, with every job able to fail the build and every "
    "action pinned to a commit.",
    "The dead-man-switch banner shows the actual revert deadline, not just that a change is pending.",
]


STATUS_PASS = "PASS"  # nosec B105
STATUS_WARNING = "WARNING"
STATUS_CRITICAL = "CRITICAL"
STATUS_INFO = "INFO"
STATUS_SKIPPED = "SKIPPED"

CATEGORIES = ["network", "ssh", "kernel", "privilege", "docker", "logs"]


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False

    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.not_found

    def __iter__(self):
        """Allow ``rc, out, err = run_cmd(...)`` as well as attribute access."""
        yield self.returncode
        yield self.stdout
        yield self.stderr


def run_cmd(args: List[str], timeout: float = 20.0) -> CmdResult:
    """Run a command with an argument list (no shell).

    Returns a CmdResult with returncode, stdout, stderr, timed_out, not_found.
    Expected failures (FileNotFoundError, TimeoutExpired) do not raise; unexpected
    exceptions are logged with the logger 'securitywizard' and returned as
    returncode=1 with the exception message in stderr.
    """
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CmdResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    except FileNotFoundError:
        logger.warning("Command not found: %s", " ".join(args))
        return CmdResult(
            returncode=127,
            stdout="",
            stderr="command not found",
            not_found=True,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Command timed out after %.1fs: %s", timeout, " ".join(args))
        return CmdResult(
            returncode=124,
            stdout="",
            stderr="timeout",
            timed_out=True,
        )
    except Exception as exc:
        logger.exception("Unexpected error running command: %s", " ".join(args))
        return CmdResult(
            returncode=1,
            stdout="",
            stderr=str(exc),
        )


def ensure_private_dir(path: str) -> None:
    """Create *path* (and any missing parents) as an owner-only (0700) directory, tightening it if it
    already existed with looser permissions.

    Passing the mode directly to makedirs, rather than relying on the default open()/mkdir request being
    narrowed by the umask, keeps a freshly created directory private regardless of the deployment's umask --
    a permissive umask (e.g. 022, common on Linux) otherwise leaves it world-readable/listable. makedirs()
    does not apply `mode` to a directory that already existed, so the explicit chmod below also upgrades one
    left behind by an older, less careful run.
    """
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        logger.warning("Failed to set private permissions on %s: %s", path, exc)


def open_private_append(path: str):
    """Open *path* for appending, creating it with owner-only (0600) permissions if it does not exist yet,
    and tightening it if it already existed with looser permissions. See ensure_private_dir for why the
    mode is passed directly to the creation call instead of relying on the umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.warning("Failed to set private permissions on %s: %s", path, exc)
    return open(path, "a", encoding="utf-8")


def read_text(path: str, default: str = "") -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except Exception as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return default


def read_text_or_none(path: str) -> Optional[str]:
    """Like read_text(), but returns None on any read failure instead of a default string.

    For callers where a failed read must be told apart from successfully reading empty or absent content:
    a default string collapsing both cases lets a read failure (permission denied, I/O error) be silently
    treated as "nothing found" or "content is safe", when in fact nothing was verified at all.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except Exception as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return None


def is_root() -> bool:
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception as exc:
        logger.warning("Failed to check euid: %s", exc)
        return False


def make_check(
    id: str,
    category: str,
    title: str,
    status: str,
    what_it_checks: str,
    risk: str,
    command: str,
    current_value: str = "",
    recommended_value: str = "",
    details=None,
    remediation_id: Optional[str] = None,
    manual_command: str = "",
) -> dict:
    if status not in (STATUS_PASS, STATUS_WARNING, STATUS_CRITICAL, STATUS_INFO, STATUS_SKIPPED):
        logger.warning("Unknown status %r for check %s, defaulting to INFO", status, id)
        status = STATUS_INFO
    return {
        "id": id,
        "category": category,
        "title": title,
        "status": status,
        "what_it_checks": what_it_checks,
        "risk": risk,
        "command": command,
        "current_value": current_value,
        "recommended_value": recommended_value,
        "details": details if details is not None else [],
        "remediation_id": remediation_id,
        "manual_command": manual_command,
    }


def skipped_check(
    id: str,
    category: str,
    title: str,
    what_it_checks: str,
    risk: str,
    command: str,
    reason: str,
    remediation_id: Optional[str] = None,
) -> dict:
    return {
        "id": id,
        "category": category,
        "title": title,
        "status": STATUS_SKIPPED,
        "what_it_checks": what_it_checks,
        "risk": risk,
        "command": command,
        "current_value": reason,
        "recommended_value": "",
        "details": [reason],
        "remediation_id": remediation_id,
        "manual_command": "",
    }
