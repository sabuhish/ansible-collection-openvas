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
        self.used_by: dict[str, list[str]] = {}  # object id -> names of the tasks that use it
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
        if tag in ("create_target", "modify_target", "delete_target"):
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
        response.extend(self._with_usage(obj, command.get("tasks") == "1") for obj in sent)
        count = ET.SubElement(response, f"{kind}_count")
        count.text = str(len(objects))
        ET.SubElement(count, "filtered").text = str(len(found))
        ET.SubElement(count, "page").text = str(len(sent))
        return response

    def _with_usage(self, obj: ET.Element, with_tasks: bool) -> ET.Element:
        shown = copy.deepcopy(obj)
        tasks = self.used_by.get(obj.get("id", ""), [])
        ET.SubElement(shown, "in_use").text = "1" if tasks else "0"
        if with_tasks:
            listing = ET.SubElement(shown, "tasks")
            for task in tasks:
                ET.SubElement(ET.SubElement(listing, "task", id=str(uuid.uuid4())), "name").text = task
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
