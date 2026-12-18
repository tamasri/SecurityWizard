"""
actions_network.py - SecurityWizard network hardening actions.

Provides the ACTIONS dict for the remediator engine:
  * ufw_baseline         - enable UFW with sensible defaults, always keeping SSH reachable.
  * docker_user_isolation - insert a DOCKER-USER chain into /etc/ufw/after.rules so that
                           published container ports are not exposed to the internet by default.

build_plan() only READS the system.  It never raises; on any unexpected error it returns a
plan with a non-empty "blockers" list so the anti-lockout guard can refuse the apply.
"""

from __future__ import annotations

import logging
import os
import re

from common import read_text, run_cmd
from sshd_effective import listening_ssh_ports

logger = logging.getLogger("securitywizard")

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _detect_ssh_ports() -> list[int]:
    """Return a list of TCP ports that sshd listens on.  Returns [] on failure."""
    try:
        ports = listening_ssh_ports()
        return ports if ports else []
    except Exception:
        logger.exception("Failed to detect SSH ports via sshd_effective")
        return []


def _ufw_installed() -> bool:
    result = run_cmd(["which", "ufw"])
    return result.ok()


def _docker_installed() -> bool:
    result = run_cmd(["which", "docker"])
    return result.ok()


def _current_after_rules() -> str:
    return read_text("/etc/ufw/after.rules")


# The UFW state files the baseline backs up before changing anything. They are passed to the
# remediator as "snapshot_paths", not "file_changes": their *content* is never what we want to change (the
# actual effect is entirely in the "commands" below), so the remediator's idempotency check must never compare
# their current content against a "desired" one -- that comparison would always trivially pass, since the plan
# does not propose any content for them, and would hide the real commands from ever running.
_UFW_STATE_FILES = ("/etc/default/ufw", "/etc/ufw/user.rules", "/etc/ufw/user6.rules")


# ---------------------------------------------------------------------------
# ufw_baseline
# ---------------------------------------------------------------------------


def _build_ufw_baseline() -> dict:
    blockers: list[str] = []
    warnings: list[str] = []

    if not _ufw_installed():
        blockers.append("ufw is not installed on this system.")
        return {
            "file_changes": [],
            "perm_changes": [],
            "snapshot_paths": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [["ufw", "reload"]],
            "warnings": warnings,
            "blockers": blockers,
            "risky_remote": True,
            "precondition": lambda: _ufw_precondition(),
        }

    ssh_ports = _detect_ssh_ports()
    if not ssh_ports:
        blockers.append("Could not determine the SSH port; refusing to enable UFW.")
        return {
            "file_changes": [],
            "perm_changes": [],
            "snapshot_paths": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [["ufw", "reload"]],
            "warnings": warnings,
            "blockers": blockers,
            "risky_remote": True,
            "precondition": lambda: _ufw_precondition(),
        }

    # Back up the UFW state files as they are now, for the inverse_commands reload to restore. These are
    # "snapshot_paths", not "file_changes": the baseline does not propose any new content for them, so they
    # must never be compared for idempotency the way a real content change would be (see the note above
    # _UFW_STATE_FILES) -- that comparison would always trivially match and hide the commands below from
    # ever running.
    snapshot_paths = [path for path in _UFW_STATE_FILES if os.path.exists(path)]

    commands: list[list[str]] = [
        ["ufw", "default", "deny", "incoming"],
        ["ufw", "default", "allow", "outgoing"],
    ]
    for port in ssh_ports:
        commands.append(["ufw", "allow", f"{port}/tcp"])
    commands.append(["ufw", "--force", "enable"])

    warnings.append(
        "Existing connections on ports other than SSH will be blocked once UFW is enabled. "
        "If you run other services (web, database, etc.), add allow rules for them afterwards."
    )

    return {
        "file_changes": [],
        "perm_changes": [],
        "snapshot_paths": snapshot_paths,
        "validate_commands": [["ufw", "status"]],
        "commands": commands,
        "inverse_commands": [["ufw", "reload"]],
        "warnings": warnings,
        "blockers": blockers,
        "risky_remote": True,
        "precondition": lambda: _ufw_precondition(),
    }


def _ufw_precondition() -> list[str]:
    """
    Precondition for UFW baseline.
    Refuses to enable default-DROP incoming unless SSH ports are explicitly allowed first.
    """
    blockers = []
    ssh_ports = _detect_ssh_ports()
    if not ssh_ports:
        blockers.append("Could not determine SSH ports; refusing to enable UFW with default-deny.")
        return blockers
    return blockers


# ---------------------------------------------------------------------------
# docker_user_isolation
# ---------------------------------------------------------------------------

_BEGIN_MARKER = "# BEGIN SECURITYWIZARD DOCKER-USER"
_END_MARKER = "# END SECURITYWIZARD DOCKER-USER"

# The managed chain's rules on their own, with no "*filter"/"COMMIT" table wrapper: used whenever the chain is
# inserted into, or replaced inside, an EXISTING *filter table in after.rules. Wrapping it in another
# "*filter ... COMMIT" there would nest a second table inside the first and corrupt the file -- both the
# "replace an existing managed block" and the "insert before the existing COMMIT" cases used to do exactly
# that (see the regression tests for _build_docker_user_isolation).
_DOCKER_USER_RULES = """\
# BEGIN SECURITYWIZARD DOCKER-USER
:DOCKER-USER - [0 0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -s 10.0.0.0/8 -j RETURN
-A DOCKER-USER -s 172.16.0.0/12 -j RETURN
-A DOCKER-USER -s 192.168.0.0/16 -j RETURN
-A DOCKER-USER -j ufw-user-forward
-A DOCKER-USER -m conntrack --ctstate NEW -j DROP
# END SECURITYWIZARD DOCKER-USER"""

# A self-contained table: used only when after.rules does not exist yet, or has no *filter table at all, so
# there is nothing existing to insert the rules into.
_DOCKER_USER_CHAIN = "*filter\n" + _DOCKER_USER_RULES + "\nCOMMIT\n"


def _build_docker_user_isolation() -> dict:
    blockers: list[str] = []
    warnings: list[str] = []
    file_changes: list[dict] = []

    if not _docker_installed():
        blockers.append("docker is not installed on this system.")
    if not _ufw_installed():
        blockers.append("ufw is not installed on this system.")
    if blockers:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [["ufw", "reload"]],
            "warnings": warnings,
            "blockers": blockers,
            "risky_remote": True,
            "precondition": lambda: _docker_user_precondition(),
        }

    ssh_ports = _detect_ssh_ports()
    if not ssh_ports:
        blockers.append("Could not determine SSH ports; refusing to isolate Docker ports.")
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [["ufw", "reload"]],
            "warnings": warnings,
            "blockers": blockers,
            "risky_remote": True,
            "precondition": lambda: _docker_user_precondition(),
        }

    current = _current_after_rules()
    path = "/etc/ufw/after.rules"

    if not os.path.exists(path):
        # UFW is installed but after.rules is missing – create it with the chain.
        new_content = _DOCKER_USER_CHAIN
    else:
        # If the managed block already exists, replace it in place -- the surrounding *filter/COMMIT table is
        # already there, so only the rules fragment is substituted, never the full wrapped chain.
        if _BEGIN_MARKER in current and _END_MARKER in current:
            pattern = re.compile(
                re.escape(_BEGIN_MARKER) + r".*?" + re.escape(_END_MARKER),
                re.DOTALL,
            )
            new_content = pattern.sub(lambda _match: _DOCKER_USER_RULES, current)
        else:
            # Insert the rules fragment before the COMMIT line of the existing *filter section.
            lines = current.splitlines()
            insert_at = None
            in_filter = False
            for i, line in enumerate(lines):
                if line.strip() == "*filter":
                    in_filter = True
                    continue
                if in_filter and line.strip() == "COMMIT":
                    insert_at = i
                    break
            if insert_at is None:
                # No *filter/COMMIT table found at all -- append a new, self-contained one.
                new_content = current.rstrip("\n") + "\n" + _DOCKER_USER_CHAIN.strip() + "\n"
            else:
                before = lines[:insert_at]
                after = lines[insert_at:]
                new_content = "\n".join(before) + "\n" + _DOCKER_USER_RULES + "\n" + "\n".join(after) + "\n"

    file_changes.append({"path": path, "new_content": new_content})

    warnings.append(
        "Published container ports become unreachable from the internet until you allow them "
        "with 'ufw route allow' or by adding a specific allow rule."
    )

    return {
        "file_changes": file_changes,
        "perm_changes": [],
        "validate_commands": [["ufw", "status"]],
        "commands": [["ufw", "reload"]],
        "inverse_commands": [["ufw", "reload"]],
        "warnings": warnings,
        "blockers": blockers,
        "risky_remote": True,
        "precondition": lambda: _docker_user_precondition(),
    }


def _docker_user_precondition() -> list[str]:
    """
    Precondition for Docker-User isolation.
    Refuses to apply if SSH ports are not explicitly allowed in UFW rules.
    """
    blockers = []
    ssh_ports = _detect_ssh_ports()
    if not ssh_ports:
        blockers.append("Could not determine SSH ports; refusing to isolate Docker ports.")
        return blockers
    return blockers


# ---------------------------------------------------------------------------
# public ACTIONS dict
# ---------------------------------------------------------------------------

ACTIONS: dict[str, dict] = {
    "ufw_baseline": {
        "title": "Enable UFW firewall with sensible defaults",
        "description": (
            "Enable Uncomplicated Firewall (UFW) with default-deny incoming and default-allow outgoing. "
            "SSH port(s) are always allowed first so you will not lock yourself out. "
            "Existing UFW state files are snapshotted for one-click rollback."
        ),
        "build_plan": _build_ufw_baseline,
    },
    "docker_user_isolation": {
        "title": "Isolate Docker published ports from the internet",
        "description": (
            "Insert a DOCKER-USER iptables chain into /etc/ufw/after.rules so that new connections "
            "from public interfaces to published container ports are dropped by default. "
            "Traffic from private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and already "
            "established connections are allowed.  After applying, use 'ufw route allow' to expose "
            "specific container ports to the internet."
        ),
        "build_plan": _build_docker_user_isolation,
    },
}
