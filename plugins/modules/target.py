#!/usr/bin/python
# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

DOCUMENTATION = r"""
module: target
short_description: Manage scan targets in OpenVAS / Greenbone (gvmd)
version_added: 0.1.0
description:
  - Create, update or delete a scan target in gvmd. A target is the list of hosts that a scan task
    scans, plus how to scan them (ports, login credentials, how to check that a host is up).
  - The target is found by its exact O(name). Only options that are set are compared and changed;
    options left out keep their current value in gvmd.
author:
  - sabuhish (@sabuhish)
extends_documentation_fragment:
  - sabuhish.openvas.gmp
attributes:
  check_mode:
    description: Can run in check mode and return the changed status without changing gvmd.
    support: full
  diff_mode:
    description: Returns the target before and after the change in --diff mode.
    support: full
options:
  name:
    description:
      - Name of the target. gvmd allows several targets with the same name; this module fails if it
        finds more than one.
    type: str
    required: true
  state:
    description:
      - V(present) creates the target or updates it to match the options.
      - V(absent) moves the target to the gvmd trash. It can be restored from there in the web interface.
    type: str
    choices: [present, absent]
    default: present
  hosts:
    description:
      - Hosts to scan, as IP addresses, ranges, CIDR networks or host names.
      - Order does not matter. Required with O(state=present).
    type: list
    elements: str
  exclude_hosts:
    description:
      - Hosts to leave out of the scan. Use V([]) to remove all exclusions.
    type: list
    elements: str
  comment:
    description:
      - Free text comment.
      - A comment can be changed but not removed, because python-gvm cannot send an empty comment.
    type: str
  port_list:
    description:
      - Name or UUID of the port list that says which ports to scan.
      - Required when the target is created.
    type: str
  ssh_credential:
    description:
      - Name or UUID of the credential to log in to the hosts over SSH. Use V("") to remove it.
    type: str
  ssh_port:
    description:
      - Port for the SSH login. Needs O(ssh_credential), and can't be combined with O(ssh_credential="").
      - If not set when an SSH credential is added, gvmd uses port 22.
    type: int
  smb_credential:
    description:
      - Name or UUID of the credential to log in to Windows hosts over SMB. Use V("") to remove it.
    type: str
  esxi_credential:
    description:
      - Name or UUID of the credential to log in to VMware ESXi hosts. Use V("") to remove it.
    type: str
  snmp_credential:
    description:
      - Name or UUID of the SNMP credential. Use V("") to remove it.
    type: str
  alive_test:
    description:
      - How gvmd checks that a host is up before scanning it.
    type: str
    choices:
      - Scan Config Default
      - ICMP Ping
      - TCP-ACK Service Ping
      - TCP-SYN Service Ping
      - ARP Ping
      - ICMP & TCP-ACK Service Ping
      - ICMP & ARP Ping
      - TCP-ACK Service & ARP Ping
      - ICMP, TCP-ACK Service & ARP Ping
      - Consider Alive
notes:
  - While a task uses the target, gvmd only allows changes to O(comment) and O(alive_test), and refuses
    to delete it. The module then fails and names those tasks. Tasks in the trash don't count.
"""

EXAMPLES = r"""
- name: Manage OpenVAS targets
  hosts: localhost
  module_defaults:
    group/sabuhish.openvas.gmp:
      host: gvm.example.com
      cafile: /etc/ssl/certs/example-ca.pem
      username: ansible
      password: "{{ gvm_password }}"
  tasks:
    - name: Web servers are a scan target
      sabuhish.openvas.target:
        name: web-servers
        hosts:
          - 192.0.2.10
          - 192.0.2.11
        port_list: All IANA assigned TCP
        ssh_credential: scan-user
        ssh_port: 2222
        alive_test: ICMP Ping

    - name: Office network, without the printers
      sabuhish.openvas.target:
        name: office
        port_list: All TCP and Nmap top 100 UDP
        hosts:
          - 198.51.100.0/24
        exclude_hosts:
          - 198.51.100.200-198.51.100.250

    - name: Remove an old target
      sabuhish.openvas.target:
        name: legacy-servers
        state: absent
"""

RETURN = r"""
target:
  description:
    - The target as it is in gvmd after the task. Empty after O(state=absent).
    - In check mode, the target as it would be.
  returned: always
  type: dict
  contains:
    id:
      description: UUID of the target. V(null) in check mode when the target would be created.
      type: str
      sample: 7d5d0a4e-2f4a-4bd4-9c1f-0c4d1f6c1b2a
    name:
      description: Name of the target.
      type: str
      sample: web-servers
    hosts:
      description: Hosts to scan, sorted.
      type: list
      elements: str
      sample: [192.0.2.10, 192.0.2.11]
    exclude_hosts:
      description: Hosts left out of the scan, sorted.
      type: list
      elements: str
      sample: []
    comment:
      description: Comment.
      type: str
      sample: ""
    port_list_id:
      description: UUID of the port list.
      type: str
      sample: 33d0cd82-57c6-11e1-8ed1-406186ea4fc5
    ssh_credential_id:
      description: UUID of the SSH credential, or an empty string.
      type: str
    ssh_port:
      description: Port for the SSH login, or V(null) without an SSH credential.
      type: int
      sample: 22
    smb_credential_id:
      description: UUID of the SMB credential, or an empty string.
      type: str
    esxi_credential_id:
      description: UUID of the ESXi credential, or an empty string.
      type: str
    snmp_credential_id:
      description: UUID of the SNMP credential, or an empty string.
      type: str
    alive_test:
      description: How gvmd checks that a host is up.
      type: str
      sample: Scan Config Default
    tasks:
      description: Names of the tasks that use this target.
      type: list
      elements: str
      sample: [weekly-web-scan]
"""

import traceback
from typing import Any

from ansible_collections.sabuhish.openvas.plugins.module_utils.gmp import (
    GmpError,
    Gvmd,
    gmp_module,
    gmp_session,
)

try:
    from gvm.errors import GvmError, GvmResponseError
except ImportError:
    GvmError = GvmResponseError = GmpError  # gmp_module() fails first when python-gvm is missing

CREDENTIALS = ("ssh", "smb", "esxi", "snmp")
ALIVE_TESTS = [
    "Scan Config Default",
    "ICMP Ping",
    "TCP-ACK Service Ping",
    "TCP-SYN Service Ping",
    "ARP Ping",
    "ICMP & TCP-ACK Service Ping",
    "ICMP & ARP Ping",
    "TCP-ACK Service & ARP Ping",
    "ICMP, TCP-ACK Service & ARP Ping",
    "Consider Alive",
]
NO_CREDENTIAL = "0"
DEFAULT_SSH_PORT = 22


def main() -> None:
    module = gmp_module(
        {
            "name": {"type": "str", "required": True},
            "state": {"type": "str", "default": "present", "choices": ["present", "absent"]},
            "hosts": {"type": "list", "elements": "str"},
            "exclude_hosts": {"type": "list", "elements": "str"},
            "comment": {"type": "str"},
            "port_list": {"type": "str"},
            "ssh_credential": {"type": "str"},
            "ssh_port": {"type": "int"},
            "smb_credential": {"type": "str"},
            "esxi_credential": {"type": "str"},
            "snmp_credential": {"type": "str"},
            "alive_test": {"type": "str", "choices": ALIVE_TESTS},
        },
        supports_check_mode=True,
        required_if=[("state", "present", ["hosts"])],
        required_by={"ssh_port": "ssh_credential"},
    )
    try:
        with gmp_session(module.params) as gvmd:
            result = ensure_target(gvmd, module.params, module.check_mode)
    except (GmpError, GvmError, OSError) as exc:
        module.fail_json(msg=str(exc), exception=traceback.format_exc())
    module.exit_json(**result)


def ensure_target(gvmd: Gvmd, params: dict[str, Any], check_mode: bool) -> dict[str, Any]:
    name = params["name"]
    current = gvmd.find("target", name, tasks=True)
    before = describe(current) if current is not None else {}

    if params["state"] == "absent":
        if current is not None and not check_mode:
            _refused_while_in_use(before, "delete", lambda: gvmd.gmp.delete_target(before["id"]))
        return _result(current is not None, before, {})

    wanted = desired(gvmd, params)
    if not wanted["hosts"]:
        raise GmpError("hosts must list at least one host")

    if current is None:
        if "port_list_id" not in wanted:
            raise GmpError(f"port_list is required to create target '{name}'")
        if check_mode:
            return _result(True, before, _predict(_empty(name), wanted))
        reply = gvmd.gmp.create_target(name, **_create_arguments(wanted))
        if not reply.get("id"):
            raise GmpError(f"gvmd created target '{name}' but did not return its id")
        return _result(True, before, _read_back(gvmd, reply.get("id"), name, wanted))

    changes = {key: value for key, value in wanted.items() if before[key] != value}
    if changes.get("comment") == "":
        raise GmpError(f"cannot remove the comment of target '{name}': python-gvm cannot send an empty comment")
    if not changes:
        return _result(False, before, before)
    if check_mode:
        return _result(True, before, _predict(before, changes))
    _refused_while_in_use(
        before, "change", lambda: gvmd.gmp.modify_target(before["id"], **_modify_arguments(changes, before))
    )
    return _result(True, before, _read_back(gvmd, before["id"], name, changes))


def desired(gvmd: Gvmd, params: dict[str, Any]) -> dict[str, Any]:
    """The target's wanted state, for the options that are set. References are resolved to UUIDs."""
    if params["ssh_credential"] == "" and params["ssh_port"] is not None:
        raise GmpError("ssh_port needs an SSH credential; leave ssh_port out when removing ssh_credential")
    if params["ssh_port"] is not None and not 1 <= params["ssh_port"] <= 65535:
        raise GmpError(f"ssh_port must be between 1 and 65535, got {params['ssh_port']}")
    wanted: dict[str, Any] = {}
    for key in ("hosts", "exclude_hosts"):
        if params[key] is not None:
            wanted[key] = _hosts(params[key])
    for key in ("comment", "ssh_port", "alive_test"):
        if params[key] is not None:
            wanted[key] = params[key]
    if params["port_list"] is not None:
        wanted["port_list_id"] = gvmd.resolve_id("port_list", params["port_list"])
    for kind in CREDENTIALS:
        credential = params[f"{kind}_credential"]
        if credential is not None:
            wanted[f"{kind}_credential_id"] = gvmd.resolve_id("credential", credential) if credential else ""
    return wanted


def describe(target: Any) -> dict[str, Any]:
    """The target from a gvmd reply, in the same shape as desired()."""
    ssh_port = target.findtext("ssh_credential/port")
    return {
        "id": target.get("id"),
        "name": target.findtext("name"),
        "hosts": _hosts([target.findtext("hosts") or ""]),
        "exclude_hosts": _hosts([target.findtext("exclude_hosts") or ""]),
        "comment": target.findtext("comment") or "",
        "port_list_id": _reference(target, "port_list"),
        **{f"{kind}_credential_id": _reference(target, f"{kind}_credential") for kind in CREDENTIALS},
        "ssh_port": int(ssh_port) if ssh_port and _reference(target, "ssh_credential") else None,
        "alive_test": target.findtext("alive_tests") or "",
        "tasks": [task.findtext("name") for task in target.findall("tasks/task")],
    }


def _create_arguments(wanted: dict[str, Any]) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "hosts": wanted["hosts"],
        "exclude_hosts": wanted.get("exclude_hosts") or None,
        "comment": wanted.get("comment") or None,
        "port_list_id": wanted.get("port_list_id"),
        "alive_test": wanted.get("alive_test"),
        "ssh_credential_port": wanted.get("ssh_port"),
    }
    for kind in CREDENTIALS:
        arguments[f"{kind}_credential_id"] = wanted.get(f"{kind}_credential_id") or None
    return arguments


def _modify_arguments(changes: dict[str, Any], before: dict[str, Any]) -> dict[str, Any]:
    """Arguments for python-gvm's modify_target that change exactly the changed fields.

    python-gvm clears exclude_hosts when hosts are sent alone, and sends the SSH port only together
    with the SSH credential, so those are always sent in pairs.
    """
    arguments: dict[str, Any] = {}
    if "hosts" in changes or "exclude_hosts" in changes:
        arguments["hosts"] = changes.get("hosts", before["hosts"])
        arguments["exclude_hosts"] = changes.get("exclude_hosts", before["exclude_hosts"]) or [""]
    for key in ("comment", "port_list_id", "alive_test"):
        if key in changes:
            arguments[key] = changes[key]
    for kind in CREDENTIALS:
        key = f"{kind}_credential_id"
        if key in changes or (kind == "ssh" and "ssh_port" in changes):
            arguments[key] = changes.get(key, before[key]) or NO_CREDENTIAL
    if arguments.get("ssh_credential_id", NO_CREDENTIAL) != NO_CREDENTIAL:
        arguments["ssh_credential_port"] = changes.get("ssh_port", before["ssh_port"])
    return arguments


def _refused_while_in_use(before: dict[str, Any], action: str, command: Any) -> None:
    """Run a modify or delete command, and name the tasks if gvmd refuses because the target is in use."""
    try:
        command()
    except GvmResponseError as exc:
        if "in use" not in (exc.message or "").lower() or not before["tasks"]:
            raise
        tasks = ", ".join(f"'{task}'" for task in before["tasks"])
        raise GmpError(
            f"gvmd refused to {action} target '{before['name']}': {exc.message}. It is used by these tasks: {tasks}"
        ) from exc


def _predict(base: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """The target as check mode expects gvmd to store it. gvmd uses SSH port 22 when none is given."""
    after = {**base, **changes}
    if not after["ssh_credential_id"]:
        after["ssh_port"] = None
    elif after["ssh_port"] is None:
        after["ssh_port"] = DEFAULT_SSH_PORT
    return after


def _read_back(gvmd: Gvmd, target_id: str, name: str, sent: dict[str, Any]) -> dict[str, Any]:
    """Read the target after a write, and fail if gvmd did not store what was sent."""
    target = gvmd.get("target", target_id, tasks=True)
    if target is None:
        raise GmpError(f"target '{name}' ({target_id}) disappeared from gvmd right after it was saved")
    after = describe(target)
    for key, value in sent.items():
        if after[key] != value:
            raise GmpError(
                f"gvmd stored {key} of target '{name}' as {after[key]!r} instead of {value!r}. "
                "Running the task again would change it again, so please report this"
            )
    return after


def _result(changed: bool, before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    return {"changed": changed, "target": after, "diff": {"before": before, "after": after}}


def _empty(name: str) -> dict[str, Any]:
    return {
        "id": None,
        "name": name,
        "hosts": [],
        "exclude_hosts": [],
        "comment": "",
        "port_list_id": "",
        **{f"{kind}_credential_id": "" for kind in CREDENTIALS},
        "ssh_port": None,
        "alive_test": "",
        "tasks": [],
    }


def _hosts(values: list[str]) -> list[str]:
    return sorted({host.strip() for value in values for host in value.split(",") if host.strip()})


def _reference(target: Any, tag: str) -> str:
    element = target.find(tag)
    return (element.get("id") or "") if element is not None else ""


if __name__ == "__main__":
    main()
