# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""An in-memory gvmd that speaks just enough GMP over a real socket for the unit tests."""

from __future__ import annotations

import copy
import re
import socketserver
import ssl
import threading
import uuid
import xml.etree.ElementTree as ET
from typing import Any

GMP_VERSION = "22.7"
DEFAULT_SSH_PORT = "22"
TARGET_REFERENCES = {
    "port_list": "port_list",
    "ssh_credential": "credential",
    "smb_credential": "credential",
    "esxi_credential": "credential",
    "snmp_credential": "credential",
}
CHANGEABLE_IN_USE = {"name", "comment", "alive_tests"}  # checked against gvmd 26.46 (GMP 22.7)

COMMANDS = {
    "create_target",
    "modify_target",
    "delete_target",
    "create_port_list",
    "modify_port_list",
    "delete_port_list",
    "create_port_range",
    "delete_port_range",
}


def reply(command: str, status: str = "200", text: str = "OK", **attributes: str) -> ET.Element:
    return ET.Element(f"{command}_response", status=status, status_text=text, **attributes)


class FakeGvmd:
    def __init__(self, username: str = "admin", password: str = "secret") -> None:
        self.username = username
        self.password = password
        self.objects: dict[str, dict[str, ET.Element]] = {}
        self.commands: list[ET.Element] = []
        self.server_names: list[str | None] = []
        self.connections = 0
        self.version = GMP_VERSION
        self.hang_up_on: str | None = None
        self.ignore: str | None = None
        self.fail: dict[str, tuple[str, str]] = {}  # command tag -> (status, status_text) to answer with
        self.max_rows = 1000  # gvmd's "Max Rows Per Page": the cap for rows=-1
        self.used_by: dict[str, list[str]] = {}  # object id -> names of the tasks or targets that use it
        self.trash: dict[str, dict[str, ET.Element]] = {}
        self.params: dict[str, Any] = {}
        self._server: socketserver.BaseServer | None = None

    def add(self, tag: str, name: str, **fields: str) -> str:
        object_id = str(uuid.uuid4())
        obj = ET.Element(tag, id=object_id)
        ET.SubElement(obj, "name").text = name
        for field, value in fields.items():
            ET.SubElement(obj, field).text = value
        self.objects.setdefault(tag, {})[object_id] = obj
        return object_id

    def target(self, object_id: str) -> dict[str, Any]:
        """A stored target as plain values, for assertions."""
        obj = self.objects["target"][object_id]
        return {
            "name": obj.findtext("name"),
            "hosts": obj.findtext("hosts"),
            "exclude_hosts": obj.findtext("exclude_hosts"),
            "comment": obj.findtext("comment"),
            "alive_tests": obj.findtext("alive_tests"),
            "ssh_port": obj.findtext("ssh_credential/port"),
            **{reference: obj.find(reference).get("id") for reference in TARGET_REFERENCES},
        }

    def add_port_list(self, name: str, ports: str = "T:80", predefined: str = "0") -> str:
        """Ports are like T:22,80-90,U:53."""
        port_list_id = self.add("port_list", name, comment="", predefined=predefined)
        for kind, start, end in _port_ranges(ports):
            self._add_range(port_list_id, kind, start, end)
        return port_list_id

    def ports(self, port_list_id: str) -> list[str]:
        """A stored port list's ranges like 'tcp 80-90', for assertions."""
        ranges = self.objects["port_list"][port_list_id].findall("port_ranges/port_range")
        return sorted(f"{r.findtext('type')} {r.findtext('start')}-{r.findtext('end')}" for r in ranges)

    def serve_unix(self, path: str) -> None:
        self._start(socketserver.ThreadingUnixStreamServer(path, _Handler), None)
        self.params = self._params(socket_path=path)

    def serve_tls(self, certfile: str, keyfile: str, cafile: str, maximum_version: ssl.TLSVersion | None = None) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        if maximum_version is not None:
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            context.maximum_version = maximum_version
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.sni_callback = lambda sock, name, ctx: self.server_names.append(name)
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self._start(server, context)
        self.params = self._params(host="localhost", port=server.server_address[1], cafile=cafile)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()

    def answer(self, command: ET.Element, session: dict[str, str]) -> ET.Element | None:
        tag = command.tag
        if tag == self.ignore:
            return None
        if tag in self.fail:
            return reply(tag, *self.fail[tag])
        if tag == "get_version":
            response = reply(tag)
            ET.SubElement(response, "version").text = self.version
            return response
        if tag == "authenticate":
            if (command.findtext("credentials/username"), command.findtext("credentials/password")) == (
                self.username,
                self.password,
            ):
                session["user"] = self.username
                return reply(tag)
            return reply(tag, "400", "Authentication failed")
        if "user" not in session:
            return reply(tag, "400", "Only command GET_VERSION is allowed before AUTHENTICATE")
        listing = re.fullmatch(r"get_(\w+)s", tag)
        if listing:
            return self._get(tag, listing.group(1), command)
        if tag in COMMANDS:
            return getattr(self, f"_{tag}")(command)
        return reply(tag, "400", "Bogus command name")

    def _create_target(self, command: ET.Element) -> ET.Element:
        tag = command.tag
        name = command.findtext("name")
        if not name:
            return reply(tag, "400", "CREATE_TARGET requires a NAME")
        if not command.findtext("hosts"):
            return reply(tag, "400", "CREATE_TARGET requires a HOSTS")
        if any(obj.findtext("name") == name for obj in self.objects.get("target", {}).values()):
            return reply(tag, "400", "Target exists already")
        if command.find("port_list") is None and command.find("port_range") is None:
            return reply(tag, "400", "One of PORT_LIST and PORT_RANGE are required")
        missing = self._missing_reference(tag, command)
        if missing is not None:
            return missing
        target_id = self.add("target", name, comment="", hosts="", exclude_hosts="", alive_tests="Scan Config Default")
        target = self.objects["target"][target_id]
        for reference in TARGET_REFERENCES:
            ET.SubElement(target, reference, id="")
        self._apply_target(target, command)
        return reply(tag, "201", "OK, resource created", id=target_id)

    def _modify_target(self, command: ET.Element) -> ET.Element:
        tag = command.tag
        target_id = command.get("target_id", "")
        target = self.objects.get("target", {}).get(target_id)
        if target is None:
            return reply(tag, "404", f"Failed to find target '{target_id}'")
        if self.used_by.get(target_id) and {child.tag for child in command} - CHANGEABLE_IN_USE:
            return reply(tag, "400", "Target is in use")
        if command.find("exclude_hosts") is not None and command.find("hosts") is None:
            return reply(tag, "400", "EXCLUDE_HOSTS requires a HOSTS")
        missing = self._missing_reference(tag, command)
        if missing is not None:
            return missing
        self._apply_target(target, command)
        return reply(tag)

    def _delete_target(self, command: ET.Element) -> ET.Element:
        tag = command.tag
        target_id = command.get("target_id", "")
        if target_id not in self.objects.get("target", {}):
            return reply(tag, "404", f"Failed to find target '{target_id}'")
        if self.used_by.get(target_id):
            return reply(tag, "400", "Target is in use")
        target = self.objects["target"].pop(target_id)
        if command.get("ultimate") != "1":
            self.trash.setdefault("target", {})[target_id] = target
        return reply(tag)

    def _create_port_list(self, command: ET.Element) -> ET.Element:
        tag = command.tag
        name = command.findtext("name", "")
        if any(obj.findtext("name") == name for obj in self.objects.get("port_list", {}).values()):
            return reply(tag, "400", "Port list exists already")
        port_list_id = self.add_port_list(name, command.findtext("port_range", ""))
        self.objects["port_list"][port_list_id].find("comment").text = command.findtext("comment", "")
        return reply(tag, "201", "OK, resource created", id=port_list_id)

    def _modify_port_list(self, command: ET.Element) -> ET.Element:
        port_list = self.objects["port_list"][command.get("port_list_id", "")]
        if port_list.findtext("predefined") == "1":
            return reply(command.tag, "400", "Permission denied")
        for field in ("name", "comment"):  # gvmd clears the one that is not sent
            port_list.find(field).text = command.findtext(field, "")
        return reply(command.tag)

    def _delete_port_list(self, command: ET.Element) -> ET.Element:
        port_list_id = command.get("port_list_id", "")
        if self.used_by.get(port_list_id):
            return reply(command.tag, "400", "Port list is in use")
        self.trash.setdefault("port_list", {})[port_list_id] = self.objects["port_list"].pop(port_list_id)
        return reply(command.tag)

    def _create_port_range(self, command: ET.Element) -> ET.Element:
        port_list_id = command.find("port_list").get("id", "")
        kind = command.findtext("type", "").lower()
        start, end = int(command.findtext("start", "")), int(command.findtext("end", ""))
        if self.used_by.get(port_list_id):
            return reply(command.tag, "400", "Port list is in use")
        for node in self.objects["port_list"][port_list_id].findall("port_ranges/port_range"):
            if node.findtext("type") == kind and start <= int(node.findtext("end")) and int(node.findtext("start")) <= end:
                return reply(command.tag, "400", "New range overlaps an existing range")
        range_id = self._add_range(port_list_id, kind, start, end)
        return reply(command.tag, "201", "OK, resource created", id=range_id)

    def _delete_port_range(self, command: ET.Element) -> ET.Element:
        """Works even while the port list is in use, like gvmd 26.46."""
        for port_list in self.objects["port_list"].values():
            for node in port_list.findall("port_ranges/port_range"):
                if node.get("id") == command.get("port_range_id"):
                    port_list.find("port_ranges").remove(node)
                    return reply(command.tag)
        return reply(command.tag, "404", "Failed to find port range")

    def _add_range(self, port_list_id: str, kind: str, start: int, end: int) -> str:
        port_list = self.objects["port_list"][port_list_id]
        ranges = port_list.find("port_ranges")
        if ranges is None:
            ranges = ET.SubElement(port_list, "port_ranges")
        range_id = str(uuid.uuid4())
        node = ET.SubElement(ranges, "port_range", id=range_id)
        for field, value in (("start", start), ("end", end), ("type", kind)):
            ET.SubElement(node, field).text = str(value)
        return range_id

    def _missing_reference(self, tag: str, command: ET.Element) -> ET.Element | None:
        for reference, kind in TARGET_REFERENCES.items():
            node = command.find(reference)
            if node is None or node.get("id") in ("", "0"):
                continue
            if node.get("id") not in self.objects.get(kind, {}):
                return reply(tag, "404", f"Failed to find {kind} '{node.get('id')}'")
        return None

    def _apply_target(self, target: ET.Element, command: ET.Element) -> None:
        for field in ("name", "comment", "hosts", "exclude_hosts", "alive_tests"):
            value = command.findtext(field)
            if value is not None:
                if field.endswith("hosts"):
                    value = ", ".join(host.strip() for host in value.split(",") if host.strip())
                target.find(field).text = value
        for reference in TARGET_REFERENCES:
            node = command.find(reference)
            if node is None:
                continue
            stored = target.find(reference)
            stored.set("id", "" if node.get("id") == "0" else node.get("id", ""))
            if reference == "ssh_credential":
                for port in stored.findall("port"):
                    stored.remove(port)
                ET.SubElement(stored, "port").text = (
                    (node.findtext("port") or DEFAULT_SSH_PORT) if stored.get("id") else ""
                )

    def _get(self, tag: str, kind: str, command: ET.Element) -> ET.Element:
        objects = self.objects.get(kind, {})
        object_id = command.get(f"{kind}_id")
        filter_string = command.get("filter", "")
        if object_id:
            if object_id not in objects:
                return reply(tag, "404", f"Failed to find {kind} '{object_id}'")
            found = [objects[object_id]]
        else:
            name = re.search(r'name="([^"]*)"', filter_string)
            found = [obj for obj in objects.values() if name is None or name.group(1) == obj.findtext("name")]
        sent = found[: self._rows(filter_string)] if not object_id else found
        response = reply(tag)
        response.extend(self._with_usage(obj, command) for obj in sent)
        count = ET.SubElement(response, f"{kind}_count")
        count.text = str(len(objects))
        ET.SubElement(count, "filtered").text = str(len(found))
        ET.SubElement(count, "page").text = str(len(sent))
        return response

    def _with_usage(self, obj: ET.Element, command: ET.Element) -> ET.Element:
        shown = copy.deepcopy(obj)
        users = self.used_by.get(obj.get("id", ""), [])
        ET.SubElement(shown, "in_use").text = "1" if users else "0"
        user_kind = "target" if obj.tag == "port_list" else "task"
        if command.get(f"{user_kind}s") == "1":
            listing = ET.SubElement(shown, f"{user_kind}s")
            for user in users:
                ET.SubElement(ET.SubElement(listing, user_kind, id=str(uuid.uuid4())), "name").text = user
        ranges = shown.find("port_ranges")
        if ranges is not None and command.get("details") != "1":
            shown.remove(ranges)
        return shown

    def _rows(self, filter_string: str) -> int:
        rows = re.search(r"rows=(-?\d+)", filter_string)
        if rows is None:
            return 10
        wanted = int(rows.group(1))
        return self.max_rows if wanted < 0 else min(wanted, self.max_rows)

    def _start(self, server: Any, context: ssl.SSLContext | None) -> None:
        server.daemon_threads = True
        server.fake = self
        server.ssl_context = context
        self._server = server
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def _params(self, **connection: Any) -> dict[str, Any]:
        return {
            "host": None,
            "port": 9390,
            "socket_path": None,
            "cafile": None,
            "username": self.username,
            "password": self.password,
            "timeout": 5,
            **connection,
        }


def _port_ranges(ports: str) -> list[tuple[str, int, int]]:
    ranges = []
    kind = "tcp"
    for part in ports.split(","):
        if ":" in part:
            letter, part = part.split(":")
            kind = {"T": "tcp", "U": "udp"}[letter]
        start, dash, end = part.partition("-")
        ranges.append((kind, int(start), int(end or start)))
    return ranges


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        fake: FakeGvmd = self.server.fake  # type: ignore[attr-defined]
        context: ssl.SSLContext | None = self.server.ssl_context  # type: ignore[attr-defined]
        conn = self.request
        fake.connections += 1
        if context is not None:
            try:
                conn = context.wrap_socket(conn, server_side=True)
            except OSError:
                return
        session: dict[str, str] = {}
        parser = ET.XMLPullParser(("start", "end"))
        depth = 0
        while True:
            try:
                data = conn.recv(65536)
            except OSError:
                return
            if not data:
                return
            parser.feed(data)
            for event, node in parser.read_events():
                depth += 1 if event == "start" else -1
                if event == "end" and depth == 0:
                    fake.commands.append(node)
                    if node.tag == fake.hang_up_on:
                        return
                    response = fake.answer(node, session)
                    if response is not None:
                        conn.sendall(ET.tostring(response))
                    parser = ET.XMLPullParser(("start", "end"))
                    break
