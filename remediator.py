import difflib
import json
import logging
import os
import secrets
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import common
import deadman
import security

logger = logging.getLogger("securitywizard")


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _snap_id(rid, suffix=""):
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "_" + rid + suffix


def _new_snapshot_dir(remediation_id):
    """Create a fresh, exclusively-owned snapshot directory under the backup root.

    _snap_id()'s timestamp has only one-second resolution, so two applies of the same action within the
    same second produce the same id; creating non-exclusively (as ensure_private_dir does, by design, for
    directories meant to be reused) would silently merge the second apply's manifest into the first one's
    directory, overwriting its recorded pre-state. os.makedirs() without exist_ok raises if the leaf already
    exists, which is exactly the collision signal needed here -- on that signal, retry with a random suffix
    appended to the id (still composed only of lowercase hex digits and underscores, so it still matches
    SNAPSHOT_ID_RE without any change there) instead of silently reusing it.
    """
    common.ensure_private_dir(_bdir())
    snap_id = _snap_id(remediation_id)
    for _attempt in range(10):
        snap_dir = os.path.join(_bdir(), snap_id)
        try:
            os.makedirs(snap_dir, mode=0o700)
        except FileExistsError:
            snap_id = _snap_id(remediation_id, suffix="_" + secrets.token_hex(3))
            continue
        try:
            os.chmod(snap_dir, 0o700)
        except OSError as exc:
            logger.warning("Failed to set private permissions on %s: %s", snap_dir, exc)
        return snap_dir
    raise RuntimeError(f"could not allocate a unique snapshot directory for {remediation_id}")


ACTIONS = {}
for _mod in ("actions_network", "actions_ssh", "actions_system"):
    try:
        m = __import__(_mod)
        ACTIONS.update(m.ACTIONS)
    except ImportError:
        pass


def _validate_remediation_id(rid: str) -> bool:
    """The registry of actions is the allowlist: only a registered id can ever be previewed or applied."""
    return isinstance(rid, str) and rid in ACTIONS


# Reentrant: apply()'s own failure paths call rollback() to auto-revert while still holding this lock, and
# that call must not deadlock against itself.
_lock = threading.RLock()


def _is_root():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _drun():
    return security.is_dry_run_only()


def _allow_nonroot():
    return os.environ.get("SECURITYWIZARD_ALLOW_NONROOT", "") == "1"


def _bdir():
    return os.environ.get("SECURITYWIZARD_BACKUP_DIR", "/var/backups/securitywizard")


def _run_cmd(args: List[str], timeout: float = 120.0) -> Tuple[int, str, str]:
    try:
        r = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        logger.exception("Unexpected error running command %s", " ".join(args))
        return 1, "", str(e)


def _file_snapshot(path, snap_dir):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    rel = path.lstrip("/")
    dest = os.path.join(snap_dir, rel)
    d = os.path.dirname(dest)
    if d:
        # This mirrors the backed-up file's own path *inside our private snapshot tree*, which can hold a
        # copy of sensitive content (e.g. a password-hash file) -- unlike _atomic_write's makedirs, which
        # creates directories at the real, shared system path a file_changes entry targets and must never be
        # touched, this directory is entirely ours and must stay owner-only.
        common.ensure_private_dir(d)
    shutil.copy2(path, dest)
    if _is_root():
        try:
            os.chown(dest, st.st_uid, st.st_gid)  # type: ignore[attr-defined]
        except (OSError, PermissionError):
            pass
    return {
        "path": path,
        "existed": True,
        "backup_file": dest,
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
    }


def _perm_snapshot(path):
    """Like _file_snapshot, but for a permission-only change: records mode/uid/gid without copying the
    file's content anywhere. A perm_change never touches content, so backing it up by copying the whole file
    would needlessly duplicate what can be sensitive data (e.g. /etc/shadow's password hashes) into the
    backup directory for no reason."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return {
        "path": path,
        "existed": True,
        "backup_file": None,
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
    }


def _atomic_write(path: str, content: str, orig_stat=None) -> None:
    d = os.path.dirname(path) or "."
    if d:
        os.makedirs(d, exist_ok=True)
    fd, tmp = None, None
    try:
        fd, tmp = tempfile.mkstemp(dir=d)
        with os.fdopen(fd, "w") as f:
            f.write(content)
        if orig_stat is not None:
            os.chmod(tmp, stat.S_IMODE(orig_stat.st_mode))
            if _is_root():
                try:
                    os.chown(tmp, orig_stat.st_uid, orig_stat.st_gid)  # type: ignore[attr-defined]
                except (OSError, PermissionError):
                    pass
        else:
            os.chmod(tmp, 0o640)  # new files are not world-readable; an existing file keeps its own mode
        os.replace(tmp, path)
    except Exception:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _run_validators(validators: List[List[str]], runner) -> List[str]:
    """Run each validator command list.  Returns a list of failure messages
    (empty if all passed)."""
    failures = []
    for cmd in validators:
        rc, so, se = runner(cmd)
        if rc != 0:
            failures.append(" ".join(cmd) + " rc=" + str(rc) + (" " + se if se else ""))
    return failures


def _get_plan(rid: str) -> Optional[dict]:
    if rid not in ACTIONS:
        return None
    return ACTIONS[rid]["build_plan"]()


def _check_idempotent(plan: dict) -> bool:
    """Return True if the plan would change nothing (all file contents already
    match and all permissions already match)."""
    if not plan.get("file_changes") and not plan.get("perm_changes"):
        # Nothing to compare: a plan that only runs commands (for example the firewall baseline) can never be
        # recognised as already applied, so its commands must run. They are written to be repeatable.
        return not plan.get("commands")
    for fc in plan.get("file_changes", []):
        p = fc["path"]
        try:
            with open(p, "r") as f:
                current = f.read()
        except (OSError, IOError):
            return False
        if current != fc["new_content"]:
            return False
    for pc in plan.get("perm_changes", []):
        p = pc["path"]
        try:
            st = os.stat(p)
        except (OSError, FileNotFoundError):
            return False
        if stat.S_IMODE(st.st_mode) != pc["mode"]:
            return False
    return True


def _plan_precondition(plan: dict) -> List[str]:
    """Reasons given by the plan's own anti-lockout check; an error in the check counts as a refusal."""
    check = plan.get("precondition")
    if not callable(check):
        return []
    try:
        result = check()
    except Exception as exc:
        logger.exception("precondition check failed")
        return ["precondition check failed: %s" % exc]
    if not result:
        return []
    if isinstance(result, (list, tuple)):
        return [str(item) for item in result]
    return [str(result)]


def preview(remediation_id: str) -> dict:
    out: Dict[str, Any] = {
        "remediation_id": remediation_id,
        "title": "",
        "description": "",
        "commands": [],
        "diffs": [],
        "perm_changes": [],
        "warnings": [],
        "blocked": False,
        "blocked_reason": None,
        "requires_root": False,
    }
    try:
        if not _validate_remediation_id(remediation_id):
            out["blocked"] = True
            out["blocked_reason"] = "Unknown remediation"
            return out
        info = ACTIONS[remediation_id]
        out["title"] = info.get("title", "")
        out["description"] = info.get("description", "")
        try:
            plan = info["build_plan"]()
        except Exception:
            out["blocked"] = True
            out["blocked_reason"] = "build_plan raised an exception"
            return out
        for fc in plan.get("file_changes", []):
            p = fc["path"]
            new = fc["new_content"]
            try:
                with open(p, "r") as f:
                    old = f.read()
            except (OSError, IOError):
                old = ""
            diff = list(
                difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile="current", tofile="proposed")
            )
            out["diffs"].append({"path": p, "before": old, "after": new, "unified_diff": "".join(diff)})
        for pc in plan.get("perm_changes", []):
            p = pc["path"]
            try:
                st = os.stat(p)
                cur = oct(stat.S_IMODE(st.st_mode))[2:].zfill(4)
            except (OSError, FileNotFoundError):
                cur = "missing"
            out["perm_changes"].append({"path": p, "current_mode": cur, "new_mode": oct(pc["mode"])[2:]})
        out["commands"] = [shlex.join(c) for c in plan.get("commands", [])]
        out["warnings"] = list(plan.get("warnings", []))
        refusals = list(plan.get("blockers") or []) + _plan_precondition(plan)
        if refusals:
            out["blocked"] = True
            out["blocked_reason"] = "; ".join(refusals)
        out["requires_root"] = True
    except Exception as e:
        out["blocked"] = True
        out["blocked_reason"] = str(e)
    return out


def apply(remediation_id: str, confirm: bool = False, runner=None, precondition=None) -> dict:
    """Apply a remediation.

    *runner* is an optional callable ``(args: List[str]) -> (rc, stdout, stderr)``
    used instead of ``_run_cmd`` (for tests).  *precondition* is an optional
    callable ``(plan) -> Optional[str]`` that may refuse the change.

    Returns a dict with keys ``ok``, ``message``, ``snapshot_id``, ``output``,
    and optionally ``deadman_token`` / ``deadline`` for risky_remote actions.
    """
    out: Dict[str, Any] = {"ok": False, "message": "", "snapshot_id": None, "output": []}
    try:
        if not confirm:
            out["message"] = "confirm must be True"
            return out
        if _drun():
            out["message"] = "dry-run only"
            return out
        if security.is_readonly():
            # Enforced here too, not only by the route that calls apply(): read-only must hold regardless
            # of which caller reaches this function, not depend on every future call site remembering the
            # check.
            out["message"] = "read-only mode"
            return out
        if not _is_root() and not _allow_nonroot():
            out["message"] = "requires root"
            return out
        if not _validate_remediation_id(remediation_id):
            out["message"] = "Unknown remediation"
            return out
        info = ACTIONS[remediation_id]
        try:
            plan = info["build_plan"]()
        except Exception as e:
            out["message"] = "build_plan failed: " + str(e)
            return out
        if plan.get("blockers"):
            out["message"] = "blocked: " + "; ".join(plan["blockers"])
            return out
        plan_refusals = _plan_precondition(plan)
        if plan_refusals:
            out["message"] = "precondition: " + "; ".join(plan_refusals)
            return out
        if precondition is not None:
            reason = precondition(plan)
            if reason is not None:
                out["message"] = "precondition: " + reason
                return out
        if _check_idempotent(plan):
            out["message"] = "already applied"
            out["ok"] = True
            return out
        run = runner or _run_cmd
        with _lock:
            # Re-check now that we actually hold the lock: the check above ran before it, so a concurrent
            # apply() for the same action could have already finished the identical change while we were
            # waiting -- without this, we would blindly redo it (re-run commands, re-reload services, and
            # create a spurious extra snapshot for a change that was already fully applied).
            if _check_idempotent(plan):
                out["message"] = "already applied"
                out["ok"] = True
                return out
            snap_dir = _new_snapshot_dir(remediation_id)
            manifest = {
                "snapshot_id": os.path.basename(snap_dir),
                "created": _now_iso(),
                "remediation_id": remediation_id,
                "title": info.get("title", ""),
                "files": [],
                "inverse_commands": plan.get("inverse_commands", []),
            }
            for fc in plan.get("file_changes", []):
                p = fc["path"]
                entry = _file_snapshot(p, snap_dir)
                if entry is None:
                    entry = {"path": p, "existed": False, "backup_file": None, "mode": None, "uid": None, "gid": None}
                manifest["files"].append(entry)
            for pc in plan.get("perm_changes", []):
                p = pc["path"]
                entry = _perm_snapshot(p)
                if entry is None:
                    entry = {"path": p, "existed": False, "backup_file": None, "mode": None, "uid": None, "gid": None}
                manifest["files"].append(entry)
            for p in plan.get("snapshot_paths", []):
                # Backed up for the inverse_commands restore only; unlike file_changes/perm_changes there is no
                # proposed new content or mode for these paths, so _check_idempotent() must never see them --
                # the plan's "commands" are the actual change, and must run every time they are not yet applied.
                entry = _file_snapshot(p, snap_dir)
                if entry is None:
                    entry = {"path": p, "existed": False, "backup_file": None, "mode": None, "uid": None, "gid": None}
                manifest["files"].append(entry)
            with open(os.path.join(snap_dir, "manifest.json"), "w") as f:
                json.dump(manifest, f, indent=2)
            out["snapshot_id"] = os.path.basename(snap_dir)

            # Arm the dead-man switch here, before any mutation runs, not after: the snapshot above is already
            # durable, so a crash anywhere between this point and the final "applied" below still leaves a
            # recovery schedule behind (recover_deadman() reverts it on the next startup). Arming only after the
            # mutation ran left a window where a crash mid-change had nothing to revert it.
            deadman_token = None
            if info.get("risky_remote") or plan.get("risky_remote"):
                deadman_token = "DM-" + remediation_id
                minutes = info.get("deadman_minutes") or plan.get("deadman_minutes") or 5
                deadline = time.time() + minutes * 60.0

                def _revert():
                    rollback(out["snapshot_id"], force=True)

                deadman.arm(
                    deadman_token,
                    _revert,
                    minutes,
                    _bdir(),
                    info={"snapshot_id": out["snapshot_id"], "remediation_id": remediation_id},
                )
                out["deadman_token"] = deadman_token
                out["deadline"] = deadline

            for fc in plan.get("file_changes", []):
                p = fc["path"]
                try:
                    st = os.stat(p)
                except (OSError, FileNotFoundError):
                    st = None
                _atomic_write(p, fc["new_content"], st)
            for pc in plan.get("perm_changes", []):
                os.chmod(pc["path"], pc["mode"])
            for cmd in plan.get("validate_commands", []):
                rc, so, se = run(cmd)
                out["output"].append("validate " + shlex.join(cmd) + " rc=" + str(rc))
                if rc != 0:
                    rollback(out["snapshot_id"], force=True)
                    if deadman_token:
                        deadman.confirm(deadman_token, _bdir())
                        out.pop("deadman_token", None)
                        out.pop("deadline", None)
                    out["message"] = "validation failed, rolled back"
                    return out
            for cmd in plan.get("commands", []):
                rc, so, se = run(cmd)
                out["output"].append(shlex.join(cmd) + " rc=" + str(rc))
                if so:
                    out["output"].append(so)
                if se:
                    out["output"].append(se)
                if rc != 0:
                    rb = rollback(out["snapshot_id"], force=True)
                    if deadman_token:
                        deadman.confirm(deadman_token, _bdir())
                        out.pop("deadman_token", None)
                        out.pop("deadline", None)
                    if rb.get("ok"):
                        out["message"] = "command failed, rolled back: " + shlex.join(cmd)
                    else:
                        out["message"] = (
                            "command failed and rollback also failed, recovery required: "
                            + shlex.join(cmd)
                            + "; "
                            + rb.get("message", "")
                        )
                    return out
            out["ok"] = True
            out["message"] = "applied"
    except Exception as e:
        logger.exception("apply(%s) failed", remediation_id)
        out["message"] = str(e)
    return out


def recover_deadman() -> List[str]:
    """After a restart: undo unconfirmed risky changes whose safety timer ran out, re-arm the others."""
    bdir = _bdir()
    states = deadman.get_state(bdir)

    def revert_factory(token):
        snapshot_id = states.get(token, {}).get("snapshot_id")

        def revert():
            if snapshot_id:
                rollback(snapshot_id, force=True)

        return revert

    return deadman.recover_pending(bdir, revert_factory)


def list_backups():
    out = []
    try:
        b = _bdir()
        if not os.path.isdir(b):
            return out
        for name in sorted(os.listdir(b), reverse=True):
            mpath = os.path.join(b, name, "manifest.json")
            if not os.path.isfile(mpath):
                continue
            try:
                with open(mpath) as f:
                    m = json.load(f)
                out.append(
                    {
                        "snapshot_id": name,
                        "created": m.get("created", ""),
                        "remediation_id": m.get("remediation_id", ""),
                        "title": m.get("title", ""),
                        "files": [e["path"] for e in m.get("files", [])],
                    }
                )
            except (json.JSONDecodeError, OSError):
                logger.warning("Skipping unreadable backup manifest %s", mpath)
    except Exception:
        logger.exception("Could not list the backups")
    return out


def rollback(snapshot_id, force=False):
    """Restore a backup. Refused in dry-run mode, except for the automatic safety reverts (force=True)."""
    out = {"ok": False, "message": "", "restored": []}
    try:
        if _drun() and not force:
            out["message"] = "dry-run only"
            return out
        if security.is_readonly() and not force:
            # Same rationale as apply(): enforced here too, not only at the route. `force` is left exempt
            # for the dead-man watchdog's own automatic revert of a change it already applied -- the same
            # exemption dry-run already makes above.
            out["message"] = "read-only mode"
            return out
        if not snapshot_id or not all(c.isalnum() or c in "_.-" for c in snapshot_id):
            out["message"] = "invalid snapshot id"
            return out
        snap_dir = os.path.join(_bdir(), snapshot_id)
        if not os.path.isdir(snap_dir):
            out["message"] = "snapshot not found"
            return out
        # Share apply()'s lock: rollback mutates the same managed files that an in-progress apply() (or
        # another concurrent rollback -- a manual one racing the dead-man switch's automatic revert, for
        # instance) could be touching. Without serializing here too, the two could interleave their writes.
        with _lock:
            with open(os.path.join(snap_dir, "manifest.json")) as f:
                m = json.load(f)
            for entry in m.get("files", []):
                p = entry["path"]
                if entry["existed"]:
                    # A perm-only change never had its content backed up (see _perm_snapshot) -- there is
                    # nothing to copy back, only the mode/ownership to restore.
                    if entry.get("backup_file"):
                        shutil.copy2(entry["backup_file"], p)
                    os.chmod(p, entry["mode"])
                    if _is_root():
                        try:
                            os.chown(p, entry["uid"], entry["gid"])
                        except (OSError, PermissionError):
                            pass
                else:
                    if os.path.exists(p):
                        os.unlink(p)
                out["restored"].append(p)
            for cmd in m.get("inverse_commands", []):
                rc, so, se = _run_cmd(cmd)
                if rc != 0:
                    out["message"] = (
                        "files restored, but an inverse command failed, recovery required: "
                        + shlex.join(cmd)
                        + " rc="
                        + str(rc)
                        + (" " + se if se else "")
                    )
                    return out
            out["ok"] = True
            out["message"] = "rolled back"
    except Exception as e:
        out["message"] = str(e)
    return out
