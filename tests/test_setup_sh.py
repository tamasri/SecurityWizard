import subprocess
import sys

import pytest


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only behaviour (file replace semantics / a real bash)")
def test_setup_sh_syntax():
    result = subprocess.run(["bash", "-n", "setup.sh"], capture_output=True, text=True)
    assert result.returncode == 0, f"bash -n failed: {result.stderr}"


def test_setup_sh_contains_key_strings():
    with open("setup.sh", "r", encoding="utf-8") as f:
        content = f.read()
    assert "python3-venv" in content
    assert "import fastapi, uvicorn" in content
    assert "import main" in content
    assert "NoNewPrivileges=yes" in content
    assert "ProtectSystem=strict" in content
    assert "ProtectHome=read-only" in content
    assert "PrivateTmp=yes" in content
    assert "ReadWritePaths=/var/backups/securitywizard /etc /var/log" in content
    assert "CapabilityBoundingSet=" in content
    assert "RestrictAddressFamilies=" in content
    assert "SECURITYWIZARD_DRY_RUN_ONLY=1" in content
    assert "StartLimitIntervalSec=" in content
    assert "StartLimitBurst=" in content
    assert "set -e" not in content


def test_setup_sh_drops_unused_ptrace_capability():
    """Regression (SW-08): CAP_SYS_PTRACE let a compromised request handler attach to and control any other
    process on the host, and nothing in this project ptraces or inspects another process's memory -- it must
    stay out of the unit's CapabilityBoundingSet. The capabilities the service's own actions genuinely use
    (ufw/iptables via CAP_NET_ADMIN, chown/chmod via CAP_CHOWN/CAP_FOWNER, reading and writing managed files
    regardless of their current ownership/mode via CAP_DAC_READ_SEARCH/CAP_DAC_OVERRIDE) must stay."""
    with open("setup.sh", "r", encoding="utf-8") as f:
        content = f.read()
    [line] = [ln for ln in content.splitlines() if ln.startswith("CapabilityBoundingSet=")]
    caps = set(line.split("=", 1)[1].split())
    assert "CAP_SYS_PTRACE" not in caps
    assert caps == {"CAP_DAC_READ_SEARCH", "CAP_NET_ADMIN", "CAP_CHOWN", "CAP_FOWNER", "CAP_DAC_OVERRIDE"}


def test_setup_sh_pins_pip_and_requires_hashes():
    """Regression (SW-26): pip was upgraded with no version pin (not reproducible across installs), and
    requirements.txt -- hash-locked -- was installed without --require-hashes, relying on pip's own
    auto-detection rather than an explicit, enforced guarantee."""
    with open("setup.sh", "r", encoding="utf-8") as f:
        content = f.read()
    assert '"pip==' in content
    assert "pip install --upgrade pip\n" not in content
    assert "pip install --require-hashes -r requirements.txt" in content


def test_setup_sh_apt_update_not_fatal():
    with open("setup.sh", "r", encoding="utf-8") as f:
        content = f.read()
    assert "apt-get update ||" in content


def test_setup_sh_verifies_venv_python():
    with open("setup.sh", "r", encoding="utf-8") as f:
        content = f.read()
    assert "./venv/bin/python" in content
    assert "venv/bin/python" in content
