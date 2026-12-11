# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from typing import Any

import pytest

from ansible_collections.sabuhish.openvas.plugins.modules import target
from ansible_collections.sabuhish.openvas.tests.unit.fake_gvmd import FakeGvmd
from ansible_collections.sabuhish.openvas.tests.unit.module_runner import run_module


@pytest.fixture
def gvmd(fake: FakeGvmd) -> FakeGvmd:
    fake.add("port_list", "All IANA assigned TCP")
    fake.add("credential", "scan-user")
    fake.add("credential", "windows-user")
    return fake


def run(capsys: pytest.CaptureFixture[str], fake: FakeGvmd, **args: Any) -> dict[str, Any]:
    """Run the module. A port list is required to create a target, so one is used unless given."""
    connection = {key: value for key, value in fake.params.items() if value is not None}
    return run_module(capsys, target.main, {**connection, "port_list": "All IANA assigned TCP", **args})


def credential_id(fake: FakeGvmd, name: str) -> str:
    return next(id_ for id_, obj in fake.objects["credential"].items() if obj.findtext("name") == name)


def port_list_id(fake: FakeGvmd, name: str) -> str:
    return next(id_ for id_, obj in fake.objects["port_list"].items() if obj.findtext("name") == name)


def writes(fake: FakeGvmd) -> list[str]:
    return [command.tag for command in fake.commands if command.tag.split("_")[0] in ("create", "modify", "delete")]


WEB = {"name": "web", "hosts": ["192.0.2.11", "192.0.2.10"]}


def test_create(capsys, gvmd):
    result = run(
        capsys,
        gvmd,
        **WEB,
        exclude_hosts=["192.0.2.12"],
        comment="web servers",
        port_list="All IANA assigned TCP",
        ssh_credential="scan-user",
        ssh_port=2222,
        smb_credential="windows-user",
        alive_test="ICMP Ping",
    )
    assert result["changed"] is True
    stored = gvmd.target(result["target"]["id"])
    assert stored == {
        "name": "web",
        "hosts": "192.0.2.10, 192.0.2.11",
        "exclude_hosts": "192.0.2.12",
        "comment": "web servers",
        "alive_tests": "ICMP Ping",
        "ssh_port": "2222",
        "port_list": port_list_id(gvmd, "All IANA assigned TCP"),
        "ssh_credential": credential_id(gvmd, "scan-user"),
        "smb_credential": credential_id(gvmd, "windows-user"),
        "esxi_credential": "",
        "snmp_credential": "",
    }
    assert result["target"]["hosts"] == ["192.0.2.10", "192.0.2.11"]
    assert result["target"]["ssh_port"] == 2222
    assert result["diff"]["before"] == {}


def test_create_needs_a_port_list(capsys, gvmd):
    result = run(capsys, gvmd, **WEB, port_list=None)
    assert result["failed"] is True
    assert result["msg"] == "port_list is required to create target 'web'"
    assert writes(gvmd) == []


def test_port_list_can_be_left_out_once_the_target_exists(capsys, gvmd):
    run(capsys, gvmd, **WEB)
    assert run(capsys, gvmd, **WEB, port_list=None)["changed"] is False


def test_create_keeps_gvmd_defaults(capsys, gvmd):
    result = run(capsys, gvmd, **WEB)
    assert result["changed"] is True
    assert result["target"]["alive_test"] == "Scan Config Default"
    assert result["target"]["ssh_credential_id"] == ""
    assert result["target"]["ssh_port"] is None


def test_running_again_changes_nothing(capsys, gvmd):
    args = {**WEB, "port_list": "All IANA assigned TCP", "ssh_credential": "scan-user", "ssh_port": 2222}
    run(capsys, gvmd, **args)
    gvmd.commands.clear()
    result = run(capsys, gvmd, **{**args, "hosts": ["192.0.2.10", "192.0.2.11"]})
    assert result["changed"] is False
    assert writes(gvmd) == []


def test_uuids_and_names_compare_the_same(capsys, gvmd):
    run(capsys, gvmd, **WEB, port_list="All IANA assigned TCP")
    result = run(capsys, gvmd, **WEB, port_list=port_list_id(gvmd, "All IANA assigned TCP").upper())
    assert result["changed"] is False


def test_modify_changes_only_what_differs(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, exclude_hosts=["192.0.2.12"], comment="old")
    gvmd.commands.clear()
    result = run(capsys, gvmd, **WEB, comment="new")
    assert result["changed"] is True
    modify = [command for command in gvmd.commands if command.tag == "modify_target"]
    assert [child.tag for child in modify[0]] == ["comment"]
    stored = gvmd.target(created["target"]["id"])
    assert stored["comment"] == "new"
    assert stored["exclude_hosts"] == "192.0.2.12"
    assert result["diff"]["before"]["comment"] == "old"
    assert result["diff"]["after"]["comment"] == "new"


def test_changing_hosts_keeps_the_exclusions(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, exclude_hosts=["192.0.2.12"])
    run(capsys, gvmd, name="web", hosts=["192.0.2.0/24"])
    stored = gvmd.target(created["target"]["id"])
    assert stored["hosts"] == "192.0.2.0/24"
    assert stored["exclude_hosts"] == "192.0.2.12"


def test_changing_exclusions_alone(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, exclude_hosts=["192.0.2.12"])
    result = run(capsys, gvmd, **WEB, exclude_hosts=["192.0.2.13"])
    assert result["changed"] is True
    assert gvmd.target(created["target"]["id"])["exclude_hosts"] == "192.0.2.13"


def test_removing_all_exclusions(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, exclude_hosts=["192.0.2.12"])
    result = run(capsys, gvmd, **WEB, exclude_hosts=[])
    assert result["changed"] is True
    assert gvmd.target(created["target"]["id"])["exclude_hosts"] == ""
    assert run(capsys, gvmd, **WEB, exclude_hosts=[])["changed"] is False


def test_changing_the_ssh_port_keeps_the_credential(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, ssh_credential="scan-user", ssh_port=22)
    result = run(capsys, gvmd, **WEB, ssh_credential="scan-user", ssh_port=2222)
    assert result["changed"] is True
    stored = gvmd.target(created["target"]["id"])
    assert stored["ssh_port"] == "2222"
    assert stored["ssh_credential"] == credential_id(gvmd, "scan-user")


def test_changing_the_ssh_credential_keeps_the_port(capsys, gvmd):
    gvmd.add("credential", "other-user")
    created = run(capsys, gvmd, **WEB, ssh_credential="scan-user", ssh_port=2222)
    run(capsys, gvmd, **WEB, ssh_credential="other-user")
    stored = gvmd.target(created["target"]["id"])
    assert stored["ssh_credential"] == credential_id(gvmd, "other-user")
    assert stored["ssh_port"] == "2222"


def test_removing_a_credential(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, ssh_credential="scan-user", ssh_port=2222, smb_credential="windows-user")
    result = run(capsys, gvmd, **WEB, ssh_credential="")
    assert result["changed"] is True
    assert result["target"]["ssh_port"] is None
    stored = gvmd.target(created["target"]["id"])
    assert stored["ssh_credential"] == ""
    assert stored["smb_credential"] == credential_id(gvmd, "windows-user")
    assert run(capsys, gvmd, **WEB, ssh_credential="")["changed"] is False


def test_ssh_port_with_a_removed_credential_fails(capsys, gvmd):
    result = run(capsys, gvmd, **WEB, ssh_credential="", ssh_port=2222)
    assert result["failed"] is True
    assert result["msg"] == "ssh_port needs an SSH credential; leave ssh_port out when removing ssh_credential"


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_ssh_port_out_of_range_fails(capsys, gvmd, port):
    result = run(capsys, gvmd, **WEB, ssh_credential="scan-user", ssh_port=port)
    assert result["failed"] is True
    assert result["msg"] == f"ssh_port must be between 1 and 65535, got {port}"
    assert writes(gvmd) == []


def test_check_mode_predicts_the_default_ssh_port(capsys, gvmd):
    result = run(capsys, gvmd, **WEB, ssh_credential="scan-user", _ansible_check_mode=True)
    real = run(capsys, gvmd, **WEB, ssh_credential="scan-user")
    assert result["target"]["ssh_port"] == real["target"]["ssh_port"] == 22


def test_check_mode_predicts_no_ssh_port_after_removing_the_credential(capsys, gvmd):
    run(capsys, gvmd, **WEB, ssh_credential="scan-user", ssh_port=2222)
    result = run(capsys, gvmd, **WEB, ssh_credential="", _ansible_check_mode=True)
    assert result["target"]["ssh_port"] is None


def test_changing_the_alive_test_and_port_list(capsys, gvmd):
    gvmd.add("port_list", "All TCP")
    created = run(capsys, gvmd, **WEB, port_list="All IANA assigned TCP")
    result = run(capsys, gvmd, **WEB, port_list="All TCP", alive_test="Consider Alive")
    assert result["changed"] is True
    stored = gvmd.target(created["target"]["id"])
    assert stored["port_list"] == port_list_id(gvmd, "All TCP")
    assert stored["alive_tests"] == "Consider Alive"
    assert run(capsys, gvmd, **WEB, port_list="All TCP", alive_test="Consider Alive")["changed"] is False


def test_a_change_gvmd_does_not_store_fails(capsys, gvmd, monkeypatch):
    run(capsys, gvmd, **WEB, comment="old")
    original = FakeGvmd._apply_target

    def drop_comment(self, target_element, command):
        for comment in command.findall("comment"):
            command.remove(comment)
        original(self, target_element, command)

    monkeypatch.setattr(FakeGvmd, "_apply_target", drop_comment)
    result = run(capsys, gvmd, **WEB, comment="new")
    assert result["failed"] is True
    assert result["msg"].startswith("gvmd stored comment of target 'web' as 'old' instead of 'new'")


def test_removing_the_comment_fails_clearly(capsys, gvmd):
    run(capsys, gvmd, **WEB, comment="old")
    result = run(capsys, gvmd, **WEB, comment="")
    assert result["failed"] is True
    assert result["msg"] == "cannot remove the comment of target 'web': python-gvm cannot send an empty comment"


def test_names_that_only_partly_match_are_other_targets(capsys, gvmd):
    run(capsys, gvmd, name="web-old", hosts=["192.0.2.99"])
    result = run(capsys, gvmd, **WEB)
    assert result["changed"] is True
    assert len(gvmd.objects["target"]) == 2


def test_duplicate_names_fail(capsys, gvmd):
    gvmd.add("target", "web")
    gvmd.add("target", "web")
    result = run(capsys, gvmd, **WEB)
    assert result["failed"] is True
    assert "found 2 targets named 'web', expected one" in result["msg"]


def test_delete_moves_to_the_trash(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    result = run(capsys, gvmd, name="web", state="absent")
    assert result["changed"] is True
    assert result["target"] == {}
    assert result["diff"]["before"]["id"] == created["target"]["id"]
    assert created["target"]["id"] in gvmd.trash["target"]
    delete = [command for command in gvmd.commands if command.tag == "delete_target"]
    assert delete[0].get("ultimate") == "0"


def test_deleting_a_missing_target_changes_nothing(capsys, gvmd):
    result = run(capsys, gvmd, name="web", state="absent")
    assert result["changed"] is False
    assert writes(gvmd) == []


def test_check_mode_create(capsys, gvmd):
    result = run(capsys, gvmd, **WEB, ssh_credential="scan-user", _ansible_check_mode=True)
    assert result["changed"] is True
    assert result["target"]["id"] is None
    assert result["target"]["ssh_credential_id"] == credential_id(gvmd, "scan-user")
    assert "target" not in gvmd.objects
    assert writes(gvmd) == []


def test_check_mode_modify(capsys, gvmd):
    created = run(capsys, gvmd, **WEB, comment="old")
    gvmd.commands.clear()
    result = run(capsys, gvmd, **WEB, comment="new", _ansible_check_mode=True)
    assert result["changed"] is True
    assert result["target"]["comment"] == "new"
    assert gvmd.target(created["target"]["id"])["comment"] == "old"
    assert writes(gvmd) == []


def test_check_mode_delete(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    gvmd.commands.clear()
    result = run(capsys, gvmd, name="web", state="absent", _ansible_check_mode=True)
    assert result["changed"] is True
    assert created["target"]["id"] in gvmd.objects["target"]
    assert writes(gvmd) == []


def test_changing_a_target_in_use_names_the_tasks(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    gvmd.used_by[created["target"]["id"]] = ["weekly-web-scan"]
    result = run(capsys, gvmd, name="web", hosts=["192.0.2.0/24"])
    assert result["failed"] is True
    assert result["msg"] == (
        "gvmd refused to change target 'web': Target is in use. It is used by these tasks: 'weekly-web-scan'"
    )


def test_deleting_a_target_in_use_names_the_tasks(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    gvmd.used_by[created["target"]["id"]] = ["weekly-web-scan", "daily-web-scan"]
    result = run(capsys, gvmd, name="web", state="absent")
    assert result["failed"] is True
    assert result["msg"].startswith("gvmd refused to delete target 'web': Target is in use.")
    assert "'weekly-web-scan', 'daily-web-scan'" in result["msg"]


def test_in_use_without_known_tasks_shows_gvmds_answer(capsys, gvmd):
    run(capsys, gvmd, **WEB)
    gvmd.fail["delete_target"] = ("400", "Target is in use")
    result = run(capsys, gvmd, name="web", state="absent")
    assert result["failed"] is True
    assert result["msg"] == "gvmd refused the request: Target is in use (status 400)"


def test_comment_and_alive_test_can_change_while_in_use(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    gvmd.used_by[created["target"]["id"]] = ["weekly-web-scan"]
    result = run(capsys, gvmd, **WEB, comment="new", alive_test="Consider Alive")
    assert result["changed"] is True
    assert gvmd.target(created["target"]["id"])["alive_tests"] == "Consider Alive"


def test_other_refusals_are_not_blamed_on_the_tasks(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    gvmd.used_by[created["target"]["id"]] = ["weekly-web-scan"]
    gvmd.fail["modify_target"] = ("400", "Error in host specification")
    result = run(capsys, gvmd, **WEB, comment="new")
    assert result["failed"] is True
    assert result["msg"] == "gvmd refused the request: Error in host specification (status 400)"


def test_result_lists_the_tasks_using_the_target(capsys, gvmd):
    created = run(capsys, gvmd, **WEB)
    gvmd.used_by[created["target"]["id"]] = ["weekly-web-scan"]
    result = run(capsys, gvmd, **WEB)
    assert result["target"]["tasks"] == ["weekly-web-scan"]


@pytest.mark.parametrize(
    "option, value, message",
    [
        ("port_list", "No such list", "port list 'No such list' does not exist"),
        ("ssh_credential", "nobody", "credential 'nobody' does not exist"),
        ("snmp_credential", "00000000-0000-0000-0000-000000000000", "credential '00000000-0000-0000-0000-000000000000' does not exist"),
    ],
)
def test_missing_references_fail_before_any_change(capsys, gvmd, option, value, message):
    result = run(capsys, gvmd, **WEB, **{option: value})
    assert result["failed"] is True
    assert result["msg"] == message
    assert writes(gvmd) == []


def test_hosts_are_required_when_present(capsys, gvmd):
    result = run(capsys, gvmd, name="web")
    assert result["failed"] is True
    assert "state is present but all of the following are missing: hosts" in result["msg"]


def test_empty_hosts_fail(capsys, gvmd):
    result = run(capsys, gvmd, name="web", hosts=[" ", ""])
    assert result["failed"] is True
    assert result["msg"] == "hosts must list at least one host"


def test_ssh_port_needs_an_ssh_credential(capsys, gvmd):
    result = run(capsys, gvmd, **WEB, ssh_port=2222)
    assert result["failed"] is True
    assert "ssh_credential" in result["msg"]


def test_wrong_password(capsys, gvmd):
    result = run(capsys, gvmd, **WEB, password="wrong-pass")
    assert result["failed"] is True
    assert "login to gvmd as 'admin' failed" in result["msg"]
    assert "wrong-pass" not in str(result)


def test_gvmd_unreachable(capsys):
    result = run_module(
        capsys, target.main, {"socket_path": "/nonexistent/gvmd.sock", "username": "admin", "password": "S3cret", **WEB}
    )
    assert result["failed"] is True
    assert "does not exist" in result["msg"]
    assert "S3cret" not in str(result)


def test_losing_the_connection_is_a_clean_failure(capsys, gvmd):
    gvmd.hang_up_on = "create_target"
    result = run(capsys, gvmd, **WEB)
    assert result["failed"] is True
    assert result["msg"] == "Remote closed the connection"
    assert "secret" not in result["msg"]
