# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import json
import os
import socket
import ssl
import tempfile
import traceback
from contextlib import contextmanager
from unittest import mock

import pytest
from ansible.module_utils import basic
from gvm.errors import GvmError, RequiredArgument

from ansible_collections.sabuhish.openvas.plugins.module_utils import gmp
from ansible_collections.sabuhish.openvas.plugins.module_utils.gmp import (
    GmpError,
    VerifiedTLSConnection,
    gmp_module,
    gmp_session,
)
from ansible_collections.sabuhish.openvas.tests.unit.fake_gvmd import FakeGvmd

try:
    from ansible.module_utils.testing import patch_module_args
except ImportError:  # ansible-core < 2.19

    @contextmanager
    def patch_module_args(args):
        with mock.patch.object(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode()):
            yield


def test_login_over_unix_socket(fake):
    with gmp_session(fake.params) as gvmd:
        assert gvmd.gmp.get_version().findtext("version") == "22.7"


def test_wrong_password_is_reported_without_the_password(fake):
    params = {**fake.params, "password": "wrong-pass"}
    with pytest.raises(GmpError, match="login to gvmd as 'admin' failed: Authentication failed") as error:
        with gmp_session(params):
            pass
    assert "wrong-pass" not in str(error.value)


def test_find_compares_names_exactly(fake):
    web = fake.add("target", "web")
    fake.add("target", "web-old")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.find("target", "web").get("id") == web
        assert gvmd.find("target", "we") is None


def test_find_fails_on_duplicate_names(fake):
    fake.add("target", "web")
    fake.add("target", "web")
    with pytest.raises(GmpError, match="found 2 targets named 'web', expected one"):
        with gmp_session(fake.params) as gvmd:
            gvmd.find("target", "web")


def test_find_name_with_double_quote_fetches_all(fake):
    quoted = fake.add("target", 'db "primary"')
    fake.add("target", "db")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.find("target", 'db "primary"').get("id") == quoted
    assert fake.commands[-1].get("filter") == "rows=-1"


def test_resolve_id_by_name_and_by_uuid(fake):
    port_list = fake.add("port_list", "All IANA assigned TCP")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.resolve_id("port_list", "All IANA assigned TCP") == port_list
        assert gvmd.resolve_id("port_list", port_list) == port_list


def test_resolve_id_of_scan_config_uses_config_tag(fake):
    config = fake.add("config", "Full and fast")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.resolve_id("scan_config", "Full and fast") == config


@pytest.mark.parametrize("missing", ["no-such-list", "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"])
def test_resolve_id_of_missing_object_fails(fake, missing):
    with pytest.raises(GmpError, match=f"port list '{missing}' does not exist"):
        with gmp_session(fake.params) as gvmd:
            gvmd.resolve_id("port_list", missing)


def test_refused_command_shows_gvmd_reason(fake):
    with pytest.raises(GmpError, match=r"gvmd refused the request: Bogus command name \(status 400\)"):
        with gmp_session(fake.params) as gvmd:
            gvmd.gmp.help()


def test_missing_socket():
    with tempfile.TemporaryDirectory() as directory:
        params = {**_unused_params(), "socket_path": os.path.join(directory, "missing.sock")}
        with pytest.raises(GmpError, match="does not exist"):
            with gmp_session(params):
                pass


def test_gvmd_closing_the_connection(fake):
    fake.hang_up_on = "authenticate"
    with pytest.raises(GmpError, match="closed the connection"):
        with gmp_session(fake.params):
            pass


def test_gvmd_not_answering(fake):
    fake.ignore = "authenticate"
    with pytest.raises(GmpError, match="did not answer within 1 second$"):
        with gmp_session({**fake.params, "timeout": 1}):
            pass


def test_tls_sends_sni_and_verifies_the_certificate(tls_fake):
    with gmp_session(tls_fake.params) as gvmd:
        assert gvmd.gmp.get_version().findtext("version") == "22.7"
    assert tls_fake.server_names
    assert set(tls_fake.server_names) == {"localhost"}


def test_tls_rejects_an_untrusted_certificate(tls_fake):
    with pytest.raises(GmpError, match="cannot verify the TLS certificate of localhost:.*set cafile"):
        with gmp_session({**tls_fake.params, "cafile": None}):
            pass


def test_tls_rejects_a_certificate_for_another_name(tls_fake):
    with pytest.raises(GmpError, match="cannot verify the TLS certificate of 127.0.0.1") as error:
        with gmp_session({**tls_fake.params, "host": "127.0.0.1"}):
            pass
    assert "Set host to a name that the certificate is issued for" in str(error.value)
    assert "cafile" not in str(error.value)


def test_tls_connection_refused():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    params = {**_unused_params(), "host": "127.0.0.1", "port": free_port}
    with pytest.raises(GmpError, match=f"cannot connect to gvmd at 127.0.0.1:{free_port}"):
        with gmp_session(params):
            pass


def test_get_by_uuid_returns_the_object(fake):
    config = fake.add("config", "Full and fast")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.get("scan_config", config).findtext("name") == "Full and fast"


@pytest.mark.parametrize(
    "status, text",
    [("400", "Permission denied"), ("503", "Service temporarily down")],
)
def test_get_reraises_errors_other_than_404(fake, status, text):
    fake.add("port_list", "All IANA assigned TCP")
    fake.fail["get_port_lists"] = (status, text)
    with pytest.raises(GmpError, match=text) as error:
        with gmp_session(fake.params) as gvmd:
            gvmd.resolve_id("port_list", "33d0cd82-57c6-11e1-8ed1-406186ea4fc5")
    assert "does not exist" not in str(error.value)


def test_unsupported_gmp_version(fake):
    fake.version = "21.4"
    with pytest.raises(GmpError, match="cannot talk to gvmd at .*gvmd.sock: .*21.4"):
        with gmp_session(fake.params):
            pass


def test_no_permission_on_the_socket(fake):
    if os.geteuid() == 0:
        pytest.skip("root may use any socket")
    os.chmod(fake.params["socket_path"], 0)
    with pytest.raises(GmpError, match="no permission to use the gvmd socket .*gvmd.sock"):
        with gmp_session(fake.params):
            pass


@pytest.mark.parametrize(
    "setup",
    [
        lambda fake: setattr(fake, "hang_up_on", "authenticate"),
        lambda fake: setattr(fake, "ignore", "authenticate"),
        lambda fake: fake.fail.update(authenticate=("503", "Service temporarily down")),
        lambda fake: setattr(fake, "version", "21.4"),
    ],
    ids=["hang-up", "no-answer", "server-error", "old-version"],
)
def test_password_never_appears_in_errors(fake, setup):
    setup(fake)
    params = {**fake.params, "password": "S3cret-Pa55", "timeout": 1}
    with pytest.raises(GmpError) as error:
        with gmp_session(params):
            pass
    assert "S3cret-Pa55" not in "".join(traceback.format_exception(error.value))


def test_tls_reconnects_after_the_version_check(tls_fake):
    with gmp_session(tls_fake.params) as gvmd:
        assert gvmd.find("target", "web") is None
    assert tls_fake.connections == 2
    assert tls_fake.server_names == ["localhost", "localhost"]


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1_1 is deprecated:DeprecationWarning")
def test_tls_rejects_versions_below_1_2(certs):
    old = FakeGvmd()
    old.serve_tls(certs.server_cert, certs.server_key, certs.ca_cert, maximum_version=ssl.TLSVersion.TLSv1_1)
    try:
        with pytest.raises(GmpError, match="TLS handshake with localhost:.* failed"):
            with gmp_session(old.params):
                pass
    finally:
        old.stop()


def test_tls_gvmd_closing_the_connection(tls_fake):
    tls_fake.hang_up_on = "authenticate"
    port = tls_fake.params["port"]
    with pytest.raises(GmpError, match=f"gvmd at localhost:{port} closed the connection"):
        with gmp_session(tls_fake.params):
            pass


def test_tls_handshake_not_answered():
    with socket.socket() as silent:  # accepts TCP connections in the kernel, never speaks TLS
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        params = {**_unused_params(), "host": "127.0.0.1", "port": silent.getsockname()[1], "timeout": 1}
        with pytest.raises(GmpError, match="did not answer within 1 second$"):
            with gmp_session(params):
                pass


def test_tls_connection_used_before_connect():
    with pytest.raises(GmpError, match="not connected to gvmd"):
        VerifiedTLSConnection("localhost", 9390).send("<get_version/>")


@pytest.mark.parametrize("problem", ["missing", "unreadable"])
def test_cafile_problems_name_the_cafile(tls_fake, tmp_path, problem):
    cafile = tmp_path / "ca.pem"
    if problem == "unreadable":
        if os.geteuid() == 0:
            pytest.skip("root may read any file")
        cafile.write_text(open(tls_fake.params["cafile"]).read())
        cafile.chmod(0)
    with pytest.raises(GmpError) as error:
        with gmp_session({**tls_fake.params, "cafile": str(cafile)}):
            pass
    assert str(cafile) in str(error.value)
    assert "socket" not in str(error.value)


def test_cafile_that_is_not_a_certificate(tls_fake, tmp_path):
    cafile = tmp_path / "ca.pem"
    cafile.write_text("not a certificate\n")
    with pytest.raises(GmpError, match=f"cannot load cafile {cafile}"):
        with gmp_session({**tls_fake.params, "cafile": str(cafile)}):
            pass


def test_connection_errors_keep_the_original_cause(tls_fake):
    with pytest.raises(GmpError) as error:
        with gmp_session({**tls_fake.params, "cafile": None}):
            pass
    assert isinstance(error.value.__cause__, ssl.SSLCertVerificationError)


def test_tcp_permission_error_does_not_mention_a_socket(monkeypatch):
    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(socket, "create_connection", refuse)
    params = {**_unused_params(), "host": "gvmd.example", "port": 9390}
    with pytest.raises(GmpError, match="cannot connect to gvmd at gvmd.example:9390: Permission denied") as error:
        with gmp_session(params):
            pass
    assert "socket" not in str(error.value)


def test_login_during_a_server_error_is_reported_as_a_login_problem(fake):
    fake.fail["authenticate"] = ("503", "Service temporarily down")
    with pytest.raises(GmpError, match=r"login to gvmd as 'admin' failed: Service temporarily down \(status 503\)"):
        with gmp_session(fake.params):
            pass


def test_server_error_after_login_is_a_refusal(fake):
    fake.fail["get_targets"] = ("503", "Service temporarily down")
    with pytest.raises(GmpError, match=r"gvmd refused the request: Service temporarily down \(status 503\)"):
        with gmp_session(fake.params) as gvmd:
            gvmd.find("target", "web")


def test_losing_the_connection_after_login_passes_through(fake):
    fake.hang_up_on = "get_targets"
    with pytest.raises(GvmError, match="Remote closed the connection"):
        with gmp_session(fake.params) as gvmd:
            gvmd.find("target", "web")


def test_errors_in_the_callers_code_pass_through(fake):
    with pytest.raises(FileNotFoundError):
        with gmp_session(fake.params):
            open(os.path.join(tempfile.gettempdir(), "no-such-dir", "no-such-file"))


def test_python_gvm_argument_errors_pass_through(fake):
    with pytest.raises(RequiredArgument):
        with gmp_session(fake.params) as gvmd:
            gvmd.gmp.get_target("")


def test_find_returns_all_rows_beyond_the_default_page(fake):
    for number in range(15):
        fake.add("target", f"web-{number}")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.find("target", "web-14") is not None
        assert gvmd.find("target", "web") is None


def test_find_fails_when_gvmd_caps_the_rows(fake):
    fake.max_rows = 2
    for copy in range(3):
        fake.add("target", "web", comment=f"copy {copy}")
    with pytest.raises(GmpError, match="gvmd sent only 2 of the 3 targets that match 'web'.*Max Rows Per Page"):
        with gmp_session(fake.params) as gvmd:
            gvmd.find("target", "web")


def test_find_compares_case_exactly(fake):
    fake.add("target", "web")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.find("target", "WEB") is None


def test_resolve_id_accepts_an_uppercase_uuid(fake):
    port_list = fake.add("port_list", "All IANA assigned TCP")
    with gmp_session(fake.params) as gvmd:
        assert gvmd.resolve_id("port_list", port_list.upper()) == port_list


def test_resolve_id_treats_a_uuid_with_a_newline_as_a_name(fake):
    port_list = fake.add("port_list", "All IANA assigned TCP")
    with pytest.raises(GmpError, match="does not exist"):
        with gmp_session(fake.params) as gvmd:
            gvmd.resolve_id("port_list", port_list + "\n")
    assert fake.commands[-1].get("port_list_id") is None


@pytest.mark.parametrize("timeout", [0, -5])
def test_gmp_module_requires_a_positive_timeout(capsys, timeout):
    result = _fail_module(capsys, {"socket_path": "/run/gvmd/gvmd.sock", "timeout": timeout}, {})
    assert result["msg"] == f"timeout must be at least 1 second, got {timeout}"


def test_gmp_module_reads_credentials_from_the_environment(monkeypatch):
    monkeypatch.setenv("GMP_USERNAME", "admin")
    monkeypatch.setenv("GMP_PASSWORD", "S3cret-Pa55")
    with patch_module_args({"socket_path": "/run/gvmd/gvmd.sock"}):
        module = gmp_module({})
    assert module.params["username"] == "admin"
    assert module.params["password"] == "S3cret-Pa55"
    assert "S3cret-Pa55" in module.no_log_values


@pytest.mark.parametrize(
    "args, message",
    [
        ({"host": "gvmd.example", "socket_path": "/run/gvmd/gvmd.sock"}, "mutually exclusive: host|socket_path"),
        ({}, "one of the following is required: host, socket_path"),
        ({"socket_path": "/s", "name": "a", "id": "b"}, "mutually exclusive: name|id"),
    ],
)
def test_gmp_module_checks_connection_options(capsys, args, message):
    result = _fail_module(capsys, args, {"name": {"type": "str"}, "id": {"type": "str"}}, mutually_exclusive=[("name", "id")])
    assert message in result["msg"]


def test_gmp_module_without_python_gvm(capsys, monkeypatch):
    monkeypatch.setattr(gmp, "GVM_IMPORT_ERROR", "Traceback: No module named 'gvm'")
    result = _fail_module(capsys, {"socket_path": "/run/gvmd/gvmd.sock"}, {})
    assert "Failed to import the required Python library (python-gvm)" in result["msg"]
    assert "S3cret-Pa55" not in json.dumps(result)


def _fail_module(capsys, args, spec, **kwargs):
    with patch_module_args({"username": "admin", "password": "S3cret-Pa55", **args}):
        with pytest.raises(SystemExit):
            gmp_module(spec, **kwargs)
    return json.loads(capsys.readouterr().out)


def _unused_params():
    return {
        "host": None,
        "port": 9390,
        "socket_path": None,
        "cafile": None,
        "username": "admin",
        "password": "secret",
        "timeout": 2,
    }
