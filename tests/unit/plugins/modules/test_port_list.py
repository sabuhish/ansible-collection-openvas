# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from typing import Any

import pytest

from ansible_collections.sabuhish.openvas.plugins.modules import port_list
from ansible_collections.sabuhish.openvas.tests.unit.fake_gvmd import FakeGvmd
from ansible_collections.sabuhish.openvas.tests.unit.module_runner import run_module


def run(capsys: pytest.CaptureFixture[str], fake: FakeGvmd, **args: Any) -> dict[str, Any]:
    connection = {key: value for key, value in fake.params.items() if value is not None}
    return run_module(capsys, port_list.main, {**connection, "name": "web", **args})


def writes(fake: FakeGvmd) -> list[str]:
    return [command.tag for command in fake.commands if command.tag.split("_")[0] in ("create", "modify", "delete")]


def test_create(capsys, fake):
    result = run(capsys, fake, tcp_ports=[443, "80", "8000-8100"], udp_ports=["53"], comment="web servers")
    assert result["changed"] is True
    created = result["port_list"]
    assert fake.ports(created["id"]) == ["tcp 443-443", "tcp 80-80", "tcp 8000-8100", "udp 53-53"]
    assert created["tcp_ports"] == ["80", "443", "8000-8100"]
    assert created["udp_ports"] == ["53"]
    assert created["comment"] == "web servers"
    assert created["targets"] == []
    assert result["diff"] == {"before": {}, "after": created}


def test_create_with_udp_only(capsys, fake):
    result = run(capsys, fake, udp_ports=["53"])
    assert fake.ports(result["port_list"]["id"]) == ["udp 53-53"]


def test_same_again_changes_nothing(capsys, fake):
    run(capsys, fake, tcp_ports=["22", "80-90"], udp_ports=["53"], comment="c")
    before = writes(fake)
    result = run(capsys, fake, tcp_ports=["80-85", "22", "84-90"], udp_ports=["53"], comment="c")
    assert result["changed"] is False
    assert writes(fake) == before


def test_adjacent_ranges_in_gvmd_are_the_same_ports(capsys, fake):
    fake.add_port_list("web", "T:1-5,6-9")
    assert run(capsys, fake, tcp_ports=["1-9"])["changed"] is False


def test_options_left_out_are_kept(capsys, fake):
    fake.add_port_list("web", "T:80,U:53")
    assert run(capsys, fake)["changed"] is False


def test_changing_ports_touches_only_the_ranges_that_differ(capsys, fake):
    object_id = fake.add_port_list("web", "T:22,80-90,U:53")
    result = run(capsys, fake, tcp_ports=["22", "80-95"])
    assert result["changed"] is True
    assert fake.ports(object_id) == ["tcp 22-22", "tcp 80-95", "udp 53-53"]
    assert writes(fake) == ["delete_port_range", "create_port_range"]


def test_same_port_on_tcp_and_udp(capsys, fake):
    object_id = fake.add_port_list("web", "T:53")
    run(capsys, fake, udp_ports=["53"])
    assert fake.ports(object_id) == ["tcp 53-53", "udp 53-53"]


def test_empty_list_removes_all_ports_of_a_protocol(capsys, fake):
    object_id = fake.add_port_list("web", "T:80,U:53")
    assert run(capsys, fake, udp_ports=[])["port_list"]["udp_ports"] == []
    assert fake.ports(object_id) == ["tcp 80-80"]


@pytest.mark.parametrize("comment", ["new", ""])
def test_changing_the_comment_keeps_the_name(capsys, fake, comment):
    run(capsys, fake, tcp_ports=["80"], comment="old")
    result = run(capsys, fake, comment=comment)
    assert result["changed"] is True
    assert result["port_list"]["name"] == "web"
    assert result["port_list"]["comment"] == comment


@pytest.mark.parametrize("args", [{}, {"tcp_ports": []}, {"tcp_ports": [], "udp_ports": []}])
def test_create_needs_ports(capsys, fake, args):
    result = run(capsys, fake, **args)
    assert result["msg"] == "port list 'web' needs at least one port in tcp_ports or udp_ports"
    assert writes(fake) == []


def test_cannot_remove_the_last_port(capsys, fake):
    fake.add_port_list("web", "T:80")
    assert "needs at least one port" in run(capsys, fake, tcp_ports=[])["msg"]
    assert writes(fake) == []


@pytest.mark.parametrize("ports", ["0", "65536", "90-80", "http", "", "80-", "-80", "80,443", "T:80", "0-5"])
def test_bad_ports(capsys, fake, ports):
    result = run(capsys, fake, udp_ports=[ports])
    assert result["msg"] == f"udp_ports: '{ports}' is not a port or range of ports between 1 and 65535"
    assert writes(fake) == []


def test_delete_moves_to_the_trash(capsys, fake):
    object_id = fake.add_port_list("web")
    result = run(capsys, fake, state="absent")
    assert result["changed"] is True
    assert result["port_list"] == {}
    assert object_id in fake.trash["port_list"]


def test_delete_missing(capsys, fake):
    assert run(capsys, fake, state="absent")["changed"] is False


def test_check_mode_create(capsys, fake):
    result = run(capsys, fake, tcp_ports=["80"], _ansible_check_mode=True)
    assert result["changed"] is True
    assert result["port_list"]["id"] is None
    assert result["port_list"]["tcp_ports"] == ["80"]
    assert writes(fake) == []


@pytest.mark.parametrize("args", [{"tcp_ports": ["443"], "comment": "c"}, {"state": "absent"}])
def test_check_mode_change_and_delete(capsys, fake, args):
    fake.add_port_list("web")
    result = run(capsys, fake, **args, _ansible_check_mode=True)
    assert result["changed"] is True
    assert writes(fake) == []


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "args, refused",
    [
        ({"tcp_ports": ["443"], "comment": "c"}, "cannot change the ports of port list 'web'"),
        ({"state": "absent"}, "cannot delete port list 'web'"),
    ],
)
def test_in_use_fails_before_writing_anything(capsys, fake, args, refused, check_mode):
    object_id = fake.add_port_list("web", "T:80")
    fake.used_by[object_id] = ["office", "lab"]
    result = run(capsys, fake, **args, _ansible_check_mode=check_mode)
    assert result["msg"] == f"{refused}: it is used by these targets: 'office', 'lab'"
    assert writes(fake) == []
    assert fake.ports(object_id) == ["tcp 80-80"]


def test_in_use_allows_the_comment_and_lists_targets(capsys, fake):
    fake.used_by[fake.add_port_list("web", "T:80")] = ["office"]
    result = run(capsys, fake, tcp_ports=["80"], comment="c")
    assert result["changed"] is True
    assert result["port_list"]["targets"] == ["office"]


@pytest.mark.parametrize(
    "args, action", [({"tcp_ports": ["443"]}, "change"), ({"comment": "c"}, "change"), ({"state": "absent"}, "delete")]
)
def test_greenbone_lists_are_left_alone(capsys, fake, args, action):
    fake.add_port_list("web", predefined="1")
    result = run(capsys, fake, **args)
    assert result["msg"].startswith(f"cannot {action} port list 'web': it comes with Greenbone")
    assert writes(fake) == []


def test_greenbone_list_that_matches_is_unchanged(capsys, fake):
    fake.add_port_list("web", "T:80", predefined="1")
    assert run(capsys, fake, tcp_ports=["80"])["changed"] is False


def test_rerun_finishes_a_half_done_change(capsys, fake):
    object_id = fake.add_port_list("web", "T:80")
    fake.fail["create_port_range"] = ("500", "Internal error")
    assert "Internal error" in run(capsys, fake, tcp_ports=["443"])["msg"]
    fake.fail.clear()
    assert run(capsys, fake, tcp_ports=["443"])["changed"] is True
    assert fake.ports(object_id) == ["tcp 443-443"]


def test_change_that_gvmd_does_not_store(capsys, fake, monkeypatch):
    fake.add_port_list("web", "T:80")
    monkeypatch.setattr(fake, "_add_range", lambda *args: "id")
    assert "gvmd stored tcp_ports of port list 'web' as [] instead of ['443']" in run(capsys, fake, tcp_ports=["443"])["msg"]


def test_lost_connection_fails_cleanly(capsys, fake):
    fake.hang_up_on = "create_port_list"
    result = run(capsys, fake, tcp_ports=["80"])
    assert result["failed"] is True
    assert "closed" in result["msg"]


def test_wrong_password(capsys, fake):
    assert "login to gvmd as 'admin' failed" in run(capsys, fake, state="absent", password="wrong")["msg"]
