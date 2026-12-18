"""
actions_system.py
=================
System-level remediation actions for SecurityWizard.

All build_plan functions are read-only: they inspect files and run read-only
commands, then return a plan dict.  They never raise and never modify the system.
"""

from __future__ import annotations

import os
from typing import List, Optional, Tuple

from common import run_cmd

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _file_exists(path: str) -> bool:
    """Return True if *path* exists and is a regular file."""
    try:
        return os.path.isfile(path)
    except OSError:
        return False


def _current_mode(path: str) -> str:
    """Return the octal mode string (e.g. '0644') or 'missing'."""
    try:
        mode = os.stat(path).st_mode
        return format(mode & 0o777, "03o")
    except OSError:
        return "missing"


def _perm_plan(file_path: str, target_mode: int, title: str, description: str) -> dict:
    """Build a permission-only plan for a single file."""
    if not _file_exists(file_path):
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": [f"{file_path} does not exist"],
        }
    try:
        current_mode = os.stat(file_path).st_mode & 0o777
    except OSError:
        current_mode = None
    warnings = []
    perm_changes = [{"path": file_path, "mode": target_mode}]
    if current_mode is not None and current_mode != target_mode:
        # Only ever propose removing permission bits, never adding one: adding a bit that was not already
        # set (even if some other bit is also being removed) would relax access beyond its current, already
        # safe state, contradicting every one of these actions' own "safe because it only tightens" claim.
        would_add_bits = target_mode & ~current_mode
        if would_add_bits:
            warnings.append(
                f"{file_path} is currently {format(current_mode, '03o')}, which does not grant permission "
                f"bit(s) {format(would_add_bits, '03o')} that the {format(target_mode, '03o')} target would "
                "add. Leaving it as-is rather than relaxing it."
            )
            perm_changes = []
    return {
        "file_changes": [],
        "perm_changes": perm_changes,
        "validate_commands": [],
        "commands": [],
        "inverse_commands": [],
        "warnings": warnings,
        "blockers": [],
    }


# ---------------------------------------------------------------------------
# sysctl_baseline
# ---------------------------------------------------------------------------


def _is_container_or_multihomed() -> bool:
    """
    Detect if the host requires loose rp_filter (mode 2) instead of strict (mode 1).
    True if:
    - Docker is present (/var/lib/docker or docker binary)
    - Kubernetes is present (/etc/kubernetes or kubelet)
    - WireGuard is present (/etc/wireguard or wg binary)
    - Multiple default routes or >1 non-loopback interface with a gateway
    """
    # 1. Docker
    if os.path.isdir("/var/lib/docker"):
        return True
    rc, _, _ = run_cmd(["which", "docker"])
    if rc == 0:
        return True

    # 2. Kubernetes
    if os.path.isdir("/etc/kubernetes"):
        return True
    rc, _, _ = run_cmd(["which", "kubelet"])
    if rc == 0:
        return True

    # 3. WireGuard
    if os.path.isdir("/etc/wireguard"):
        return True
    rc, _, _ = run_cmd(["which", "wg"])
    if rc == 0:
        return True

    # 4. Multi-homed / Multiple default routes
    rc, out, _ = run_cmd(["ip", "route", "show", "default"])
    if rc == 0:
        lines = [ln for ln in out.strip().splitlines() if ln.strip()]
        if len(lines) > 1:
            return True

    # 5. >1 non-loopback interface with a gateway
    rc, out, _ = run_cmd(["ip", "-o", "-4", "route", "show"])
    if rc == 0:
        gateways = set()
        for line in out.strip().splitlines():
            if "via" in line:
                parts = line.split()
                if len(parts) > 1:
                    gateways.add(parts[1])
        if len(gateways) > 1:
            return True

    return False


_SYSCTL_PATH = "/etc/sysctl.d/99-securitywizard.conf"


def _sysctl_settings() -> List[Tuple[str, str]]:
    """The (key, desired value) pairs this baseline manages, in file order."""
    rp_filter = "2" if _is_container_or_multihomed() else "1"
    return [
        ("net.ipv4.conf.all.rp_filter", rp_filter),
        ("net.ipv4.conf.default.rp_filter", rp_filter),
        ("net.ipv4.conf.all.accept_redirects", "0"),
        ("net.ipv4.conf.default.accept_redirects", "0"),
        ("net.ipv6.conf.all.accept_redirects", "0"),
        ("net.ipv6.conf.default.accept_redirects", "0"),
        ("net.ipv4.conf.all.send_redirects", "0"),
        ("net.ipv4.tcp_syncookies", "1"),
        ("net.ipv4.conf.all.accept_source_route", "0"),
        ("kernel.dmesg_restrict", "1"),
        ("kernel.kptr_restrict", "2"),
    ]


def _get_sysctl_content(settings: List[Tuple[str, str]]) -> str:
    """Generate sysctl content with appropriate rp_filter value."""
    if _is_container_or_multihomed():
        comment = "# Loose mode (2) for containerized/multi-homed hosts"
    else:
        comment = "# Strict mode (1) for single-homed hosts"
    lines = [
        "# /etc/sysctl.d/99-securitywizard.conf",
        "# Generated by SecurityWizard - sysctl_baseline",
        comment,
    ]
    lines.extend(f"{key}={value}" for key, value in settings)
    return "\n".join(lines) + "\n"


def _read_sysctl(key: str) -> Optional[str]:
    """The kernel's current runtime value for *key*, or None if it cannot be read."""
    rc, out, _ = run_cmd(["sysctl", "-n", key])
    value = out.strip()
    return value if rc == 0 and value else None


def _build_sysctl_baseline() -> dict:
    try:
        settings = _sysctl_settings()
        content = _get_sysctl_content(settings)
        warnings = []
        if _is_container_or_multihomed():
            warnings.append(
                "Using loose rp_filter (2) because Docker/Kubernetes/WireGuard/multi-homed environment detected."
            )
        # Capture each key's CURRENT runtime value before anything changes, so rollback can restore it
        # explicitly. Removing the generated file is not enough: "sysctl --system"/"-p" only ever (re-)applies
        # values still listed in some config file -- it never restores a value for a key that no longer
        # appears in any of them, so the old runtime value would otherwise stick around forever after a
        # rollback.
        inverse_commands = []
        for key, _value in settings:
            previous = _read_sysctl(key)
            if previous is not None:
                inverse_commands.append(["sysctl", "-w", f"{key}={previous}"])
        return {
            "file_changes": [{"path": _SYSCTL_PATH, "new_content": content}],
            "perm_changes": [],
            "validate_commands": [],
            # Load only the file we manage, not every sysctl.d file on the system ("sysctl --system" would).
            "commands": [["sysctl", "-p", _SYSCTL_PATH]],
            "inverse_commands": inverse_commands,
            "warnings": warnings,
            "blockers": [],
        }
    except Exception:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": ["Unexpected error building sysctl plan"],
        }


# ---------------------------------------------------------------------------
# Permission fixes
# ---------------------------------------------------------------------------


def _build_fix_perm_passwd() -> dict:
    try:
        return _perm_plan(
            "/etc/passwd",
            0o644,
            "Fix /etc/passwd permissions",
            "Sets /etc/passwd to 0644 so all users can read it but only root can write.",
        )
    except Exception:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": ["Unexpected error"],
        }


def _build_fix_perm_shadow() -> dict:
    try:
        return _perm_plan(
            "/etc/shadow",
            0o640,
            "Fix /etc/shadow permissions",
            "Sets /etc/shadow to 0640 so only root and the shadow group can read password hashes.",
        )
    except Exception:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": ["Unexpected error"],
        }


def _build_fix_perm_group() -> dict:
    try:
        return _perm_plan(
            "/etc/group",
            0o644,
            "Fix /etc/group permissions",
            "Sets /etc/group to 0644 so all users can read group membership but only root can write.",
        )
    except Exception:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": ["Unexpected error"],
        }


def _build_fix_perm_sudoers() -> dict:
    try:
        return _perm_plan(
            "/etc/sudoers",
            0o440,
            "Fix /etc/sudoers permissions",
            "Sets /etc/sudoers to 0440 so only root can read it and no user can modify sudo rules.",
        )
    except Exception:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": ["Unexpected error"],
        }


def _build_fix_perm_sshd_config() -> dict:
    try:
        return _perm_plan(
            "/etc/ssh/sshd_config",
            0o600,
            "Fix /etc/ssh/sshd_config permissions",
            "Sets /etc/ssh/sshd_config to 0600 so only root can read and modify SSH daemon settings.",
        )
    except Exception:
        return {
            "file_changes": [],
            "perm_changes": [],
            "validate_commands": [],
            "commands": [],
            "inverse_commands": [],
            "warnings": [],
            "blockers": ["Unexpected error"],
        }


# ---------------------------------------------------------------------------
# ACTIONS registry
# ---------------------------------------------------------------------------

ACTIONS: dict[str, dict] = {
    "sysctl_baseline": {
        "title": "Apply sysctl security baseline",
        "description": (
            "Writes /etc/sysctl.d/99-securitywizard.conf with reverse-path filtering, "
            "disabled ICMP redirects, SYN cookies, source-route rejection, dmesg restriction "
            "and kernel pointer hiding, then loads just that file with sysctl -p. "
            "Safe: only the settings in this file are touched, and rollback restores each "
            "key's prior runtime value explicitly."
        ),
        "build_plan": _build_sysctl_baseline,
    },
    "fix_perm_passwd": {
        "title": "Fix /etc/passwd permissions",
        "description": (
            "Sets /etc/passwd to 0644 (rw-r--r--). All users can read it but only root can write. "
            "Safe because it only tightens write access."
        ),
        "build_plan": _build_fix_perm_passwd,
    },
    "fix_perm_shadow": {
        "title": "Fix /etc/shadow permissions",
        "description": (
            "Sets /etc/shadow to 0640 (rw-r-----). Only root and the shadow group can read "
            "password hashes. Safe because it removes world-read access to hashes."
        ),
        "build_plan": _build_fix_perm_shadow,
    },
    "fix_perm_group": {
        "title": "Fix /etc/group permissions",
        "description": (
            "Sets /etc/group to 0644 (rw-r--r--). All users can read group membership but "
            "only root can write. Safe because it only tightens write access."
        ),
        "build_plan": _build_fix_perm_group,
    },
    "fix_perm_sudoers": {
        "title": "Fix /etc/sudoers permissions",
        "description": (
            "Sets /etc/sudoers to 0440 (r--r-----). Only root can read it and no user can "
            "modify sudo rules. Safe because it removes write access for everyone except root."
        ),
        "build_plan": _build_fix_perm_sudoers,
    },
    "fix_perm_sshd_config": {
        "title": "Fix /etc/ssh/sshd_config permissions",
        "description": (
            "Sets /etc/ssh/sshd_config to 0600 (rw-------). Only root can read and modify "
            "SSH daemon settings. Safe because it removes all group and world access."
        ),
        "build_plan": _build_fix_perm_sshd_config,
    },
}
