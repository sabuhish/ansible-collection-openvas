#!/usr/bin/python
# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

DOCUMENTATION = r"""
module: port_list
short_description: Manage port lists in OpenVAS / Greenbone (gvmd)
version_added: 0.1.0
description:
  - Create, update or delete a port list in gvmd. A port list says which TCP and UDP ports of a
    target are scanned.
  - The port list is found by its exact O(name). Only options that are set are compared and changed;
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
    description: Returns the port list before and after the change in --diff mode.
    support: full
options:
  name:
    description:
      - Name of the port list.
    type: str
    required: true
  state:
    description:
      - V(present) creates the port list or updates it to match the options.
      - V(absent) moves the port list to the gvmd trash. It can be restored from there in the web
        interface.
    type: str
    choices: [present, absent]
    default: present
  tcp_ports:
    description:
      - TCP ports to scan, as single ports (V(443)) or ranges (V(8000-8100)). Order and overlaps do not
        matter.
      - This is the full list, so TCP ports that are not in it are removed. Use V([]) to remove all TCP ports.
      - The port list must have at least one TCP or UDP port.
    type: list
    elements: str
  udp_ports:
    description:
      - UDP ports to scan, in the same form as O(tcp_ports).
    type: list
    elements: str
  comment:
    description:
      - Free text comment. Use V("") to remove it.
    type: str
notes:
  - While a target uses the port list, its ports can't be changed and it can't be deleted. The module
    then fails and names those targets. Targets in the trash don't count. The comment can always be changed.
  - The module does not change or delete the port lists that come with Greenbone.
"""

EXAMPLES = r"""
- name: Manage OpenVAS port lists
  hosts: localhost
  module_defaults:
    group/sabuhish.openvas.gmp:
      host: gvm.example.com
      cafile: /etc/ssl/certs/example-ca.pem
      username: ansible
      password: "{{ gvm_password }}"
  tasks:
    - name: Ports of our web servers
      sabuhish.openvas.port_list:
        name: web-ports
        tcp_ports:
          - 22
          - 80
          - 443
          - 8000-8100
        udp_ports:
          - 53

    - name: Remove an old port list
      sabuhish.openvas.port_list:
        name: legacy-ports
        state: absent
"""

RETURN = r"""
port_list:
  description:
    - The port list as it is in gvmd after the task. Empty after O(state=absent).
    - In check mode, the port list as it would be.
  returned: always
  type: dict
  contains:
    id:
      description: UUID of the port list. V(null) in check mode when the port list would be created.
      type: str
      sample: 4c70ba24-ae34-480b-ba6f-041af91825ae
    name:
      description: Name of the port list.
      type: str
      sample: web-ports
    comment:
      description: Comment.
      type: str
      sample: ""
    tcp_ports:
      description: TCP ports and ranges, sorted. Overlapping and adjacent ranges are joined.
      type: list
      elements: str
      sample: ["22", "80", "443", "8000-8100"]
    udp_ports:
      description: UDP ports and ranges, in the same form.
      type: list
      elements: str
      sample: ["53"]
    targets:
      description: Names of the targets that use this port list.
      type: list
      elements: str
      sample: [web-servers]
"""

import re
import traceback
from typing import Any

from ansible_collections.sabuhish.openvas.plugins.module_utils.gmp import (
    GmpError,
    Gvmd,
    gmp_module,
    gmp_session,
)

try:
    from gvm.errors import GvmError
except ImportError:
    GvmError = GmpError  # gmp_module() fails first when python-gvm is missing

PROTOCOLS = {"tcp_ports": "TCP", "udp_ports": "UDP"}
PORTS = re.compile(r"([0-9]+)(?:-([0-9]+))?")
MAX_PORT = 65535


def main() -> None:
    module = gmp_module(
        {
            "name": {"type": "str", "required": True},
            "state": {"type": "str", "default": "present", "choices": ["present", "absent"]},
            "tcp_ports": {"type": "list", "elements": "str"},
            "udp_ports": {"type": "list", "elements": "str"},
            "comment": {"type": "str"},
        },
        supports_check_mode=True,
    )
    try:
        with gmp_session(module.params) as gvmd:
            result = ensure_port_list(gvmd, module.params, module.check_mode)
    except (GmpError, GvmError, OSError) as exc:
        module.fail_json(msg=str(exc), exception=traceback.format_exc())
    module.exit_json(**result)


def ensure_port_list(gvmd: Gvmd, params: dict[str, Any], check_mode: bool) -> dict[str, Any]:
    name = params["name"]
    current = _find(gvmd, name)
    before = describe(current) if current is not None else {}

    if params["state"] == "absent":
        if current is None:
            return _result(False, before, {})
        _check_allowed(current, before, "delete")
        if not check_mode:
            gvmd.gmp.delete_port_list(before["id"])
        return _result(True, before, {})

    wanted = desired(params)
    base = before or {"id": None, "name": name, "comment": "", "tcp_ports": [], "udp_ports": [], "targets": []}
    after = {**base, **wanted}
    if not after["tcp_ports"] and not after["udp_ports"]:
        raise GmpError(f"port list '{name}' needs at least one port in tcp_ports or udp_ports")

    if current is None:
        if not check_mode:
            gvmd.gmp.create_port_list(name, _port_range(after), comment=after["comment"] or None)
            after = _read_back(gvmd, name, wanted)
        return _result(True, before, after)

    changes = {key: value for key, value in wanted.items() if before[key] != value}
    if not changes:
        return _result(False, before, before)
    _check_allowed(current, before, "change", ports=bool(changes.keys() & PROTOCOLS.keys()))
    if not check_mode:
        if "comment" in changes:
            # gvmd clears the name or the comment when it is not sent, so both are always sent
            gvmd.gmp.modify_port_list(before["id"], name=name, comment=after["comment"])
        _change_ports(gvmd, current, changes)
        after = _read_back(gvmd, name, changes)
    return _result(True, before, after)


def desired(params: dict[str, Any]) -> dict[str, Any]:
    """The port list's wanted state, for the options that are set."""
    wanted: dict[str, Any] = {}
    for key in PROTOCOLS:
        if params[key] is not None:
            wanted[key] = _as_text(_merge([_parse(key, ports) for ports in params[key]]))
    if params["comment"] is not None:
        wanted["comment"] = params["comment"]
    return wanted


def describe(port_list: Any) -> dict[str, Any]:
    """The port list from a gvmd reply, in the same shape as desired()."""
    return {
        "id": port_list.get("id"),
        "name": port_list.findtext("name"),
        "comment": port_list.findtext("comment") or "",
        **{
            key: _as_text(_merge(list(_stored_ranges(port_list, protocol)))) for key, protocol in PROTOCOLS.items()
        },
        "targets": [target.findtext("name") for target in port_list.findall("targets/target")],
    }


def _find(gvmd: Gvmd, name: str) -> Any | None:
    return gvmd.find("port_list", name, details=True, targets=True)


def _check_allowed(current: Any, before: dict[str, Any], action: str, ports: bool = True) -> None:
    """Fail before changing anything that gvmd would refuse or leave half done.

    While a port list is in use, gvmd refuses new ports but still removes old ones.
    """
    name = before["name"]
    if current.findtext("predefined") == "1":
        raise GmpError(f"cannot {action} port list '{name}': it comes with Greenbone. Create your own port list instead")
    if ports and current.findtext("in_use") == "1":
        what = "the ports of port list" if action == "change" else "port list"
        targets = ", ".join(f"'{target}'" for target in before["targets"]) or "unknown"
        raise GmpError(f"cannot {action} {what} '{name}': it is used by these targets: {targets}")


def _change_ports(gvmd: Gvmd, current: Any, changes: dict[str, Any]) -> None:
    """Replace the ranges that differ. Old ranges go first, because gvmd refuses overlapping ranges."""
    for key in changes.keys() & PROTOCOLS.keys():
        stored = _stored_ranges(current, PROTOCOLS[key])
        wanted = [_parse(key, ports) for ports in changes[key]]
        for ports, range_id in stored.items():
            if ports not in wanted:
                gvmd.gmp.delete_port_range(range_id)
        for start, end in wanted:
            if (start, end) not in stored:
                gvmd.gmp.create_port_range(current.get("id"), start, end, PROTOCOLS[key])


def _stored_ranges(port_list: Any, protocol: str) -> dict[tuple[int, int], str]:
    """The port list's ranges for one protocol, as (start, end) -> range id."""
    return {
        (int(node.findtext("start")), int(node.findtext("end"))): node.get("id")
        for node in port_list.findall("port_ranges/port_range")
        if node.findtext("type").upper() == protocol
    }


def _parse(option: str, ports: str) -> tuple[int, int]:
    match = PORTS.fullmatch(ports.strip())
    start, end = (int(match[1]), int(match[2] or match[1])) if match else (0, 0)
    if not 1 <= start <= end <= MAX_PORT:
        raise GmpError(f"{option}: '{ports}' is not a port or range of ports between 1 and {MAX_PORT}")
    return start, end


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort the ranges, and join the ones that overlap or touch."""
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def _as_text(ranges: list[tuple[int, int]]) -> list[str]:
    return [str(start) if start == end else f"{start}-{end}" for start, end in ranges]


def _port_range(ports: dict[str, Any]) -> str:
    """The ports in gvmd's own notation, like T:22,80-90,U:53."""
    return ",".join(f"{PROTOCOLS[key][0]}:{','.join(ports[key])}" for key in PROTOCOLS if ports[key])


def _read_back(gvmd: Gvmd, name: str, sent: dict[str, Any]) -> dict[str, Any]:
    """Read the port list after a write, and fail if gvmd did not store what was sent."""
    port_list = _find(gvmd, name)
    if port_list is None:
        raise GmpError(f"port list '{name}' disappeared from gvmd right after it was saved")
    after = describe(port_list)
    for key, value in sent.items():
        if after[key] != value:
            raise GmpError(
                f"gvmd stored {key} of port list '{name}' as {after[key]!r} instead of {value!r}. "
                "Running the task again would change it again, so please report this"
            )
    return after


def _result(changed: bool, before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    return {"changed": changed, "port_list": after, "diff": {"before": before, "after": after}}


if __name__ == "__main__":
    main()
