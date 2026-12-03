# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Connect to gvmd over GMP and look up objects, for the sabuhish.openvas modules.

The GMP commands come from python-gvm. The TLS connection is our own, because python-gvm's
TLSConnection sends no SNI and verifies neither the server certificate nor its hostname.
"""

from __future__ import annotations

import re
import socket
import ssl
import traceback
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

from ansible.module_utils.basic import AnsibleModule, env_fallback, missing_required_lib

try:
    from gvm.connections import UnixSocketConnection
    from gvm.errors import GvmError, GvmResponseError
    from gvm.protocols.gmp import GMP
    from gvm.transforms import EtreeCheckCommandTransform
except ImportError:
    GVM_IMPORT_ERROR = traceback.format_exc()
else:
    GVM_IMPORT_ERROR = None

BUFFER_SIZE = 64 * 1024
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
REPLY_TAGS = {"scan_config": "config"}

GMP_ARGUMENT_SPEC: dict[str, Any] = {
    "host": {"type": "str"},
    "port": {"type": "int", "default": 9390},
    "socket_path": {"type": "path"},
    "username": {"type": "str", "required": True, "fallback": (env_fallback, ["GMP_USERNAME"])},
    "password": {"type": "str", "required": True, "no_log": True, "fallback": (env_fallback, ["GMP_PASSWORD"])},
    "cafile": {"type": "path"},
    "timeout": {"type": "int", "default": 60},
}


class GmpError(Exception):
    """A problem talking to gvmd, with a message written for the playbook user."""


class VerifiedTLSConnection:
    """A python-gvm connection over TLS that sends SNI and verifies the certificate and hostname."""

    def __init__(self, host: str, port: int, cafile: str | None = None, timeout: float = 60) -> None:
        self.host = host
        self.port = port
        self.cafile = cafile
        self.timeout = timeout
        self._socket: ssl.SSLSocket | None = None

    def connect(self) -> None:
        context = ssl.create_default_context(cafile=self.cafile)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        tcp = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            self._socket = context.wrap_socket(tcp, server_hostname=self.host)
        except BaseException:
            tcp.close()
            raise

    def send(self, data: bytes | str) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        self._connected().sendall(data)

    def read(self) -> bytes:
        data = self._connected().recv(BUFFER_SIZE)
        if not data:
            raise GmpError(f"gvmd at {self.host}:{self.port} closed the connection")
        return data

    def finish_send(self) -> None:
        self._connected().shutdown(socket.SHUT_WR)

    def disconnect(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None

    def _connected(self) -> ssl.SSLSocket:
        if self._socket is None:
            raise GmpError("not connected to gvmd")
        return self._socket


class Gvmd:
    """A logged-in GMP session, plus lookups that compare names exactly."""

    def __init__(self, gmp: Any) -> None:
        self.gmp = gmp

    def find(self, kind: str, name: str, **options: Any) -> Any | None:
        """Return the object of this kind named exactly `name`, or None.

        gvmd's name filter also matches partial names, so the reply is filtered again here.
        A name containing a double quote can't be put in a filter, so then all objects are fetched.
        """
        name_filter = "" if '"' in name else f'name="{name}" '
        reply = getattr(self.gmp, f"get_{kind}s")(filter_string=f"{name_filter}rows=-1", **options)
        matches = [obj for obj in reply.findall(_tag(kind)) if obj.findtext("name") == name]
        if len(matches) > 1:
            raise GmpError(
                f"found {len(matches)} {_label(kind)}s named '{name}', expected one. "
                "Rename or delete the extra ones in gvmd"
            )
        return matches[0] if matches else None

    def get(self, kind: str, object_id: str, **options: Any) -> Any | None:
        """Return the object of this kind with this id, or None if gvmd doesn't know it."""
        try:
            reply = getattr(self.gmp, f"get_{kind}")(object_id, **options)
        except GvmResponseError as exc:
            if exc.status == "404":
                return None
            raise
        return reply.find(_tag(kind))

    def resolve_id(self, kind: str, name_or_id: str) -> str:
        """Return the id of an object given by name or UUID, or fail if it doesn't exist."""
        found = self.get(kind, name_or_id) if UUID.match(name_or_id) else self.find(kind, name_or_id)
        if found is None:
            raise GmpError(f"{_label(kind)} '{name_or_id}' does not exist")
        return found.get("id")


def gmp_module(argument_spec: dict[str, Any], **kwargs: Any) -> AnsibleModule:
    """Create an AnsibleModule with the shared connection options, and fail early without python-gvm."""
    module = AnsibleModule(
        argument_spec={**GMP_ARGUMENT_SPEC, **argument_spec},
        mutually_exclusive=[("host", "socket_path"), *kwargs.pop("mutually_exclusive", [])],
        required_one_of=[("host", "socket_path"), *kwargs.pop("required_one_of", [])],
        **kwargs,
    )
    if GVM_IMPORT_ERROR:
        module.fail_json(msg=missing_required_lib("python-gvm"), exception=GVM_IMPORT_ERROR)
    return module


@contextmanager
def gmp_session(params: dict[str, Any]) -> Generator[Gvmd, None, None]:
    """Connect to gvmd, log in and yield a Gvmd. Every failure is raised as a readable GmpError."""
    where = params["socket_path"] or f"{params['host']}:{params['port']}"
    try:
        with GMP(_connection(params), transform=EtreeCheckCommandTransform()) as gmp:
            _login(gmp, params["username"], params["password"])
            yield Gvmd(gmp)
    except GmpError:
        raise
    except ssl.SSLCertVerificationError as exc:
        raise GmpError(
            f"cannot verify the TLS certificate of {where}: {exc.verify_message}. "
            "If gvmd uses a self-signed certificate or a private CA, set cafile to that CA"
        ) from None
    except ssl.SSLError as exc:
        raise GmpError(f"TLS handshake with {where} failed: {exc.reason or exc}") from None
    except TimeoutError:
        raise GmpError(f"gvmd at {where} did not answer within {params['timeout']} seconds") from None
    except PermissionError:
        raise GmpError(
            f"no permission to use the gvmd socket {where}. "
            "Run the task as a user that may use it, for example with become"
        ) from None
    except OSError as exc:
        raise GmpError(f"cannot connect to gvmd at {where}: {exc.strerror or exc}") from None
    except GvmResponseError as exc:
        raise GmpError(f"gvmd refused the request: {exc.message} (status {exc.status})") from None
    except GvmError as exc:
        raise GmpError(f"cannot talk to gvmd at {where}: {exc}") from None


def _connection(params: dict[str, Any]) -> Any:
    if params["socket_path"]:
        return UnixSocketConnection(path=params["socket_path"], timeout=params["timeout"])
    return VerifiedTLSConnection(params["host"], params["port"], params["cafile"], params["timeout"])


def _login(gmp: Any, username: str, password: str) -> None:
    try:
        gmp.authenticate(username, password)
    except GvmResponseError as exc:
        raise GmpError(f"login to gvmd as '{username}' failed: {exc.message}") from None


def _tag(kind: str) -> str:
    return REPLY_TAGS.get(kind, kind)


def _label(kind: str) -> str:
    return kind.replace("_", " ")
