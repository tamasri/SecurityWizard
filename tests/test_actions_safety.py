from unittest.mock import patch

import actions_network
import actions_ssh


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
