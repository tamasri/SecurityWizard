from unittest.mock import patch

import actions_network
import actions_ssh
import actions_system


class TestSSHPreconditions:
    def test_password_auth_refused_without_keys(self):
        """Disabling password auth when no authorized_keys exist should be blocked."""
        with patch.object(actions_ssh, "_find_authorized_keys", return_value=False):
            plan = actions_ssh._build_ssh_plan("PasswordAuthentication", "no", lockout_check=True, lockout_value="no")
            assert len(plan["blockers"]) == 1
            assert "No valid SSH public key" in plan["blockers"][0]

    def test_password_auth_allowed_with_keys(self):
        """Disabling password auth when authorized_keys exist should be allowed."""
        with patch.object(actions_ssh, "_find_authorized_keys", return_value=True):
            plan = actions_ssh._build_ssh_plan("PasswordAuthentication", "no", lockout_check=True, lockout_value="no")
            assert len(plan["blockers"]) == 0

    def test_root_login_refused_without_keys(self):
        """Restricting root login when no authorized_keys exist should be blocked."""
        with patch.object(actions_ssh, "_find_authorized_keys", return_value=False):
            plan = actions_ssh._build_ssh_plan(
                "PermitRootLogin", "prohibit-password", lockout_check=True, lockout_value="prohibit-password"
            )
            assert len(plan["blockers"]) == 1

    def test_root_login_allowed_with_keys(self):
        """Restricting root login when authorized_keys exist should be allowed."""
        with patch.object(actions_ssh, "_find_authorized_keys", return_value=True):
            plan = actions_ssh._build_ssh_plan(
                "PermitRootLogin", "prohibit-password", lockout_check=True, lockout_value="prohibit-password"
            )
            assert len(plan["blockers"]) == 0

    def test_non_lockout_action_no_blockers(self):
        """Non-lockout actions should have no blockers."""
        plan = actions_ssh._build_ssh_plan("MaxAuthTries", "3")
        assert len(plan["blockers"]) == 0


class TestSSHValidators:
    def test_ssh_validate_commands_attached(self):
        """SSH actions should have sshd -t validator."""
        plan = actions_ssh._build_ssh_plan("PasswordAuthentication", "no")
        assert plan["validate_commands"] == [["sshd", "-t"]]

    def test_ssh_risky_remote_flag(self):
        """SSH actions should be flagged as risky_remote."""
        plan = actions_ssh._build_ssh_plan("PasswordAuthentication", "no")
        assert plan["risky_remote"] is True

    def test_ssh_precondition_callable(self):
        """SSH actions should have a precondition callable."""
        plan = actions_ssh._build_ssh_plan("PasswordAuthentication", "no")
        assert callable(plan["precondition"])


class TestNetworkPreconditions:
    def test_ufw_baseline_refused_without_ssh_ports(self):
        """UFW baseline should be refused if SSH ports cannot be determined."""
        with (
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[]),
        ):
            plan = actions_network._build_ufw_baseline()
            assert len(plan["blockers"]) == 1
            assert "Could not determine the SSH port" in plan["blockers"][0]

    def test_ufw_baseline_allowed_with_ssh_ports(self):
        """UFW baseline should be allowed if SSH ports are found."""
        with (
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
        ):
            plan = actions_network._build_ufw_baseline()
            assert len(plan["blockers"]) == 0

    def test_docker_user_refused_without_ssh_ports(self):
        """Docker-User isolation should be refused if SSH ports cannot be determined."""
        with (
            patch.object(actions_network, "_docker_installed", return_value=True),
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[]),
        ):
            plan = actions_network._build_docker_user_isolation()
            assert len(plan["blockers"]) == 1
            assert "Could not determine SSH ports" in plan["blockers"][0]

    def test_docker_user_allowed_with_ssh_ports(self):
        """Docker-User isolation should be allowed if SSH ports are found."""
        with (
            patch.object(actions_network, "_docker_installed", return_value=True),
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
        ):
            plan = actions_network._build_docker_user_isolation()
            assert len(plan["blockers"]) == 0


class TestNetworkValidators:
    def test_ufw_validate_commands_attached(self):
        """UFW actions should have ufw status validator."""
        with (
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
        ):
            plan = actions_network._build_ufw_baseline()
            assert plan["validate_commands"] == [["ufw", "status"]]

    def test_ufw_risky_remote_flag(self):
        """UFW actions should be flagged as risky_remote."""
        plan = actions_network._build_ufw_baseline()
        assert plan["risky_remote"] is True

    def test_ufw_precondition_callable(self):
        """UFW actions should have a precondition callable."""
        plan = actions_network._build_ufw_baseline()
        assert callable(plan["precondition"])

    def test_docker_user_validate_commands_attached(self):
        """Docker-User actions should have ufw status validator."""
        with (
            patch.object(actions_network, "_docker_installed", return_value=True),
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
        ):
            plan = actions_network._build_docker_user_isolation()
            assert plan["validate_commands"] == [["ufw", "status"]]

    def test_docker_user_risky_remote_flag(self):
        """Docker-User actions should be flagged as risky_remote."""
        plan = actions_network._build_docker_user_isolation()
        assert plan["risky_remote"] is True

    def test_docker_user_precondition_callable(self):
        """Docker-User actions should have a precondition callable."""
        plan = actions_network._build_docker_user_isolation()
        assert callable(plan["precondition"])


class TestPlanDeterminism:
    def test_ssh_plan_deterministic(self):
        """SSH plans should be deterministic."""
        with patch.object(actions_ssh, "_find_authorized_keys", return_value=True):
            plan1 = actions_ssh._build_ssh_plan("PasswordAuthentication", "no", lockout_check=True, lockout_value="no")
            plan2 = actions_ssh._build_ssh_plan("PasswordAuthentication", "no", lockout_check=True, lockout_value="no")
            assert plan1["file_changes"] == plan2["file_changes"]
            assert plan1["commands"] == plan2["commands"]
            assert plan1["blockers"] == plan2["blockers"]

    def test_network_plan_deterministic(self):
        """Network plans should be deterministic."""
        with patch.object(actions_network, "_detect_ssh_ports", return_value=[22]):
            plan1 = actions_network._build_ufw_baseline()
            plan2 = actions_network._build_ufw_baseline()
            assert plan1["file_changes"] == plan2["file_changes"]
            assert plan1["snapshot_paths"] == plan2["snapshot_paths"]
            assert plan1["commands"] == plan2["commands"]
            assert plan1["blockers"] == plan2["blockers"]


class TestFindAuthorizedKeys:
    """Regression (SW-06/R06): the key type was assumed to always be the second whitespace-separated token
    (i.e. that every line has a leading options field), so an ordinary key line -- by far the common case --
    had its real key-type token discarded and the base64 key blob checked against key_prefixes instead, which
    can never match."""

    def _with_content(self, content):
        with (
            patch.object(actions_ssh, "read_text", return_value=content),
            patch.object(actions_ssh.glob, "glob", return_value=[]),
        ):
            return actions_ssh._find_authorized_keys()

    def test_ordinary_key_line_with_no_options_is_recognized(self):
        assert self._with_content("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVOREDACTED user@host\n") is True

    def test_key_line_with_leading_options_is_still_recognized(self):
        content = 'command="/bin/true",no-port-forwarding ssh-rsa AAAAB3NzaC1yc2EAAAADREDACTED user@host\n'
        assert self._with_content(content) is True

    def test_comment_and_blank_lines_are_ignored(self):
        assert self._with_content("# a comment\n\n") is False

    def test_no_recognized_key_type_anywhere_returns_false(self):
        assert self._with_content("not-a-key some-data\n") is False


class TestRewriteSSHDConfig:
    """Regression (SW-06/R19): the comment-out regex was case-sensitive, even though sshd matches directive
    keywords case-insensitively, and did not track Match blocks, so it also disabled a deliberately scoped
    per-connection override instead of only the global default."""

    def _rewrite(self, main_content, dropins=None):
        dropins = dropins or {}

        def fake_read_text(path, default=""):
            if path == "/etc/ssh/sshd_config":
                return main_content
            return dropins.get(path, default)

        with (
            patch.object(actions_ssh, "read_text", side_effect=fake_read_text),
            patch.object(actions_ssh.glob, "glob", return_value=sorted(dropins.keys())),
        ):
            return actions_ssh._rewrite_sshd_config("PermitRootLogin", "prohibit-password")

    def test_a_preexisting_lowercase_keyword_is_commented_out_too(self):
        new_content = self._rewrite("permitrootlogin yes\nPort 22\n")[0]["new_content"]
        assert "# permitrootlogin yes" in new_content
        assert "PermitRootLogin prohibit-password" in new_content

    def test_a_keyword_inside_a_match_block_is_left_alone(self):
        content = "PermitRootLogin yes\nMatch User deploy\n    PermitRootLogin yes\n"
        new_content = self._rewrite(content)[0]["new_content"]
        lines = new_content.splitlines()
        assert lines[0] == "# PermitRootLogin yes"
        assert "    PermitRootLogin yes" in lines  # untouched: a deliberate per-connection override
        assert "PermitRootLogin prohibit-password" in new_content

    def test_the_new_line_is_still_inserted_before_the_first_match_block(self):
        content = "Port 22\nMatch User deploy\n    PasswordAuthentication yes\n"
        lines = self._rewrite(content)[0]["new_content"].splitlines()
        match_idx = next(i for i, line in enumerate(lines) if line.strip().lower().startswith("match"))
        assert lines.index("PermitRootLogin prohibit-password") < match_idx

    def test_dropin_files_follow_the_same_rules(self):
        changes = self._rewrite("Port 22\n", dropins={"/etc/ssh/sshd_config.d/custom.conf": "permitrootlogin yes\n"})
        dropin = next(c for c in changes if c["path"] == "/etc/ssh/sshd_config.d/custom.conf")
        assert "# permitrootlogin yes" in dropin["new_content"]


class TestDockerUserIsolationContent:
    """Regression (SW-05): inserting/replacing the managed DOCKER-USER chain used to wrap it in its own
    "*filter ... COMMIT", nesting a second table inside the file's existing one and corrupting it."""

    SAMPLE_AFTER_RULES = (
        "*filter\n"
        ":ufw-user-forward - [0:0]\n"
        "-A ufw-user-forward -j RETURN\n"
        "COMMIT\n"
        "*nat\n"
        ":POSTROUTING ACCEPT [0:0]\n"
        "COMMIT\n"
    )

    def _build(self, after_rules):
        with (
            patch.object(actions_network, "_docker_installed", return_value=True),
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
            patch.object(actions_network, "_current_after_rules", return_value=after_rules),
            patch("os.path.exists", return_value=True),
        ):
            return actions_network._build_docker_user_isolation()

    def test_first_insertion_does_not_nest_a_second_table(self):
        new_content = self._build(self.SAMPLE_AFTER_RULES)["file_changes"][0]["new_content"]
        assert new_content.count("*filter") == 1
        assert new_content.count("COMMIT") == 2  # the *filter table's own, and the untouched *nat table's
        assert actions_network._BEGIN_MARKER in new_content and actions_network._END_MARKER in new_content
        filter_idx = new_content.index("*filter")
        begin_idx = new_content.index(actions_network._BEGIN_MARKER)
        first_commit_idx = new_content.index("COMMIT")
        assert filter_idx < begin_idx < first_commit_idx
        # the untouched *nat table survives exactly as it was
        assert "*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT" in new_content

    def test_reapplying_updates_the_existing_block_without_duplicating_it(self):
        first_content = self._build(self.SAMPLE_AFTER_RULES)["file_changes"][0]["new_content"]
        second_content = self._build(first_content)["file_changes"][0]["new_content"]
        assert second_content == first_content
        assert second_content.count("*filter") == 1
        assert second_content.count(actions_network._BEGIN_MARKER) == 1

    def test_a_brand_new_file_still_gets_a_self_contained_table(self):
        with (
            patch.object(actions_network, "_docker_installed", return_value=True),
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
            patch.object(actions_network, "_current_after_rules", return_value=""),
            patch("os.path.exists", return_value=False),
        ):
            plan = actions_network._build_docker_user_isolation()
        new_content = plan["file_changes"][0]["new_content"]
        assert new_content.startswith("*filter\n")
        assert new_content.rstrip("\n").endswith("COMMIT")
        assert new_content.count("*filter") == 1 and new_content.count("COMMIT") == 1


class TestUfwBaselineNeverLooksAlreadyApplied:
    def test_state_files_are_snapshot_paths_not_file_changes(self):
        """Regression (SW-04): the UFW state files must be backed up via snapshot_paths, never file_changes --
        a file_changes entry whose new_content is the file's own current content would make the remediator's
        idempotency check always pass and skip the actual "ufw enable" commands below."""
        with (
            patch.object(actions_network, "_ufw_installed", return_value=True),
            patch.object(actions_network, "_detect_ssh_ports", return_value=[22]),
            patch("os.path.exists", return_value=True),
        ):
            plan = actions_network._build_ufw_baseline()
        assert plan["file_changes"] == []
        assert set(plan["snapshot_paths"]) == set(actions_network._UFW_STATE_FILES)
        assert plan["commands"]  # the actual change must still be present


class TestPermPlanNeverRelaxes:
    """Regression (SW-07): a target mode that is stricter than or equal to the file's current permissions is
    safe to apply, but one that would GRANT a bit not already present -- even while also removing another
    bit -- relaxes access beyond what the file already had, contradicting these actions' own documented
    "safe because it only tightens access" claim."""

    def _plan(self, current_mode):
        import stat as stat_module

        fake_st = type("FakeStat", (), {"st_mode": stat_module.S_IFREG | current_mode})()
        with (
            patch("os.path.isfile", return_value=True),
            patch("os.stat", return_value=fake_st),
        ):
            return actions_system._build_fix_perm_shadow()

    def test_already_stricter_than_target_is_left_alone(self):
        plan = self._plan(0o600)  # /etc/shadow's target is 0640; 0600 is already stricter
        assert plan["perm_changes"] == []
        assert plan["warnings"]

    def test_looser_than_target_is_tightened(self):
        plan = self._plan(0o644)  # strictly looser than 0640 in every bit
        assert plan["perm_changes"] == [{"path": "/etc/shadow", "mode": 0o640}]
        assert plan["warnings"] == []

    def test_exactly_the_target_mode_is_a_no_op(self):
        plan = self._plan(0o640)
        assert plan["perm_changes"] == [{"path": "/etc/shadow", "mode": 0o640}]
        assert plan["warnings"] == []

    def test_a_mixed_mode_that_would_add_a_new_bit_is_left_alone(self):
        plan = self._plan(0o604)  # has world-read (not in target) but lacks group-read (which target adds)
        assert plan["perm_changes"] == []
        assert plan["warnings"]


class TestSysctlRollbackRestoresExactPriorValues:
    """Regression (SW-07): deleting the generated sysctl.d file does not, by itself, restore any runtime
    value -- "sysctl --system"/"-p" only ever (re-)applies keys still listed in some config file, so a key
    that disappears from every file simply keeps whatever value it was last set to, forever."""

    def test_inverse_commands_restore_each_keys_captured_prior_value(self):
        def fake_run_cmd(args):
            if args[:2] == ["sysctl", "-n"]:
                key = args[2]
                return 0, f"OLD-{key}\n", ""
            return 0, "", ""

        with (
            patch.object(actions_system, "_is_container_or_multihomed", return_value=False),
            patch.object(actions_system, "run_cmd", side_effect=fake_run_cmd),
        ):
            plan = actions_system._build_sysctl_baseline()
        settings = dict(actions_system._sysctl_settings())
        assert plan["commands"] == [["sysctl", "-p", actions_system._SYSCTL_PATH]]
        inverse_keys = {cmd[2].split("=")[0] for cmd in plan["inverse_commands"]}
        assert inverse_keys == set(settings.keys())
        for cmd in plan["inverse_commands"]:
            key, value = cmd[2].split("=", 1)
            assert value == f"OLD-{key}"

    def test_a_key_that_cannot_be_read_is_skipped_rather_than_guessed(self):
        def fake_run_cmd(args):
            if args[:2] == ["sysctl", "-n"]:
                return 1, "", "sysctl: cannot stat"
            return 0, "", ""

        with (
            patch.object(actions_system, "_is_container_or_multihomed", return_value=False),
            patch.object(actions_system, "run_cmd", side_effect=fake_run_cmd),
        ):
            plan = actions_system._build_sysctl_baseline()
        assert plan["inverse_commands"] == []
