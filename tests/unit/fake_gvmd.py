# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""An in-memory gvmd that speaks just enough GMP over a real socket for the unit tests."""

from __future__ import annotations

import re
import socketserver
import ssl
import threading
import uuid
import xml.etree.ElementTree as ET
from typing import Any

GMP_VERSION = "22.7"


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
        return reply(tag, "400", "Bogus command name")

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
            found = [
                obj
                for obj in objects.values()
                if name is None or name.group(1).lower() in obj.findtext("name", "").lower()
            ]
        sent = found[: self._rows(filter_string)]
        response = reply(tag)
        response.extend(sent)
        count = ET.SubElement(response, f"{kind}_count")
        count.text = str(len(objects))
        ET.SubElement(count, "filtered").text = str(len(found))
        ET.SubElement(count, "page").text = str(len(sent))
        return response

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
