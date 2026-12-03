# Copyright: (c) 2026, sabuhish (https://github.com/sabuhish)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations


class ModuleDocFragment:
    DOCUMENTATION = r"""
requirements:
  - python-gvm (on the host that runs the module)
options:
  host:
    description:
      - DNS name or IP address of gvmd, or of the TLS reverse proxy in front of it.
      - The connection uses TLS. O(host) is sent as the TLS server name (SNI) and must match the
        server certificate, which is always verified.
      - Exactly one of O(host) and O(socket_path) is required.
    type: str
  port:
    description:
      - TCP port of gvmd or of the reverse proxy. Only used with O(host).
    type: int
    default: 9390
  socket_path:
    description:
      - Path of gvmd's unix socket, usually V(/run/gvmd/gvmd.sock). Use this when the module runs on
        the gvmd host itself.
      - Exactly one of O(host) and O(socket_path) is required.
    type: path
  username:
    description:
      - gvmd user to log in as.
      - If not set, the E(GMP_USERNAME) environment variable is used.
    type: str
    required: true
  password:
    description:
      - Password of O(username).
      - If not set, the E(GMP_PASSWORD) environment variable is used.
    type: str
    required: true
  cafile:
    description:
      - CA certificate file (PEM) to verify the server certificate with, instead of the system CAs.
      - Use this when gvmd or the proxy has a self-signed certificate or one from a private CA.
    type: path
  timeout:
    description:
      - Seconds to wait for gvmd to connect or answer.
    type: int
    default: 60
notes:
  - Set the connection options once for all tasks with
    C(module_defaults) and the group C(group/sabuhish.openvas.gmp).
"""
