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
from contextlib import ExitStack, contextmanager
from typing import Any

from ansible.module_utils.basic import AnsibleModule, env_fallback, missing_required_lib

try:
    from gvm.connections import UnixSocketConnection
    from gvm.errors import GvmError, GvmResponseError, GvmServerError
    from gvm.protocols.gmp import GMP
    from gvm.transforms import EtreeCheckCommandTransform
except ImportError:
    GVM_IMPORT_ERROR = traceback.format_exc()
else:
    GVM_IMPORT_ERROR = None

BUFFER_SIZE = 64 * 1024
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
REPLY_TAGS = {"scan_config": "config"}
UNKNOWN_CA_ERRORS = {18, 19, 20, 21}  # OpenSSL X509_V_ERR_*: self-signed or issuer not trusted
NAME_MISMATCH_ERRORS = {62, 64}  # OpenSSL X509_V_ERR_HOSTNAME_MISMATCH, X509_V_ERR_IP_ADDRESS_MISMATCH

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
        self.timeout = timeout
        try:
            self._context = ssl.create_default_context(cafile=cafile)
        except OSError as exc:
            raise GmpError(f"cannot load cafile {cafile}: {exc.strerror or exc}") from exc
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._socket: ssl.SSLSocket | None = None

    def connect(self) -> None:
        tcp = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            self._socket = self._context.wrap_socket(tcp, server_hostname=self.host)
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
        objects = reply.findall(_tag(kind))
        _check_all_rows_sent(reply, kind, name, len(objects))
        matches = [obj for obj in objects if obj.findtext("name") == name]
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
        object_id = name_or_id.lower()
        found = self.get(kind, object_id) if UUID.fullmatch(object_id) else self.find(kind, name_or_id)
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
    if module.params["timeout"] < 1:
        module.fail_json(msg=f"timeout must be at least 1 second, got {module.params['timeout']}")
    return module


@contextmanager
def gmp_session(params: dict[str, Any]) -> Generator[Gvmd, None, None]:
    """Connect to gvmd, log in and yield a Gvmd.

    Connection and login problems, and gvmd refusing a request, are raised as a readable GmpError
    that keeps the original exception as its cause. Any other error after login, including a lost
    connection, passes through unchanged.
    """
    where = params["socket_path"] or f"{params['host']}:{params['port']}"
    connection = _connection(params)
    with ExitStack() as stack:
        try:
            gmp = stack.enter_context(GMP(connection, transform=EtreeCheckCommandTransform()))
            _login(gmp, params["username"], params["password"])
        except (OSError, GvmError) as exc:
            raise _connect_error(exc, params, where) from exc
        try:
            yield Gvmd(gmp)
        except (GvmResponseError, GvmServerError) as exc:
            raise GmpError(f"gvmd refused the request: {exc.message} (status {exc.status})") from exc


def _connection(params: dict[str, Any]) -> Any:
    if params["socket_path"]:
        return UnixSocketConnection(path=params["socket_path"], timeout=params["timeout"])
    return VerifiedTLSConnection(params["host"], params["port"], params["cafile"], params["timeout"])


def _connect_error(exc: Exception, params: dict[str, Any], where: str) -> GmpError:
    if isinstance(exc, ssl.SSLCertVerificationError):
        if exc.verify_code in UNKNOWN_CA_ERRORS:
            hint = "If gvmd uses a self-signed certificate or a private CA, set cafile to that CA"
        elif exc.verify_code in NAME_MISMATCH_ERRORS:
            hint = "Set host to a name that the certificate is issued for"
        else:
            hint = "Check the certificate that gvmd or the proxy in front of it sends"
        return GmpError(f"cannot verify the TLS certificate of {where}: {exc.verify_message}. {hint}")
    if isinstance(exc, ssl.SSLError):
        return GmpError(f"TLS handshake with {where} failed: {exc.reason or exc}")
    if isinstance(exc, TimeoutError):
        return GmpError(_no_answer(where, params["timeout"]))
    if isinstance(exc, PermissionError) and params["socket_path"]:
        return GmpError(
            f"no permission to use the gvmd socket {where}. "
            "Run the task as a user that may use it, for example with become"
        )
    if isinstance(exc, OSError):
        return GmpError(f"cannot connect to gvmd at {where}: {_reason(exc)}")
    return GmpError(f"cannot talk to gvmd at {where}: {exc}")


def _login(gmp: Any, username: str, password: str) -> None:
    try:
        gmp.authenticate(username, password)
    except (GvmResponseError, GvmServerError) as exc:
        raise GmpError(f"login to gvmd as '{username}' failed: {exc.message} (status {exc.status})") from exc


def _check_all_rows_sent(reply: Any, kind: str, name: str, received: int) -> None:
    """Fail if gvmd sent fewer objects than matched, for example because of 'Max Rows Per Page'."""
    filtered = reply.findtext(f"{_tag(kind)}_count/filtered")
    if filtered is not None and int(filtered) > received:
        raise GmpError(
            f"gvmd sent only {received} of the {filtered} {_label(kind)}s that match '{name}', "
            "probably because of its 'Max Rows Per Page' setting. Raise that setting in gvmd"
        )


def _no_answer(where: str, timeout: int) -> str:
    return f"gvmd at {where} did not answer within {timeout} second{'' if timeout == 1 else 's'}"


def _reason(exc: Exception) -> str:
    return getattr(exc, "strerror", None) or str(exc)


def _tag(kind: str) -> str:
    return REPLY_TAGS.get(kind, kind)


def _label(kind: str) -> str:
    return kind.replace("_", " ")
