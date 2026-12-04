# Contributing

## Set up

Ansible only finds a collection whose folder path ends in `ansible_collections/<namespace>/<name>`,
so clone it like this:

```bash
git clone https://github.com/sabuhish/ansible-collection-openvas.git ansible_collections/sabuhish/openvas
cd ansible_collections/sabuhish/openvas
make install      # uv sync: creates .venv with ansible-core, pytest and python-gvm
```

You need [uv](https://docs.astral.sh/uv/). `make install PYTHON=3.13` uses another Python version.

## Running tests

The unit tests run python-gvm and our connection code against a fake gvmd
(`tests/unit/fake_gvmd.py`) on a temporary unix socket or a TLS port on localhost. They never connect
to a real gvmd.

```bash
make test     # quick run with pytest
make lint     # pep8, pylint and module docs checks
make units    # the unit tests the way CI runs them
make sanity   # all ansible-test sanity checks
```

ansible-test only sees files tracked by git, so `git add` new files before `make units`, `make lint`
or `make sanity`. When adding a test dependency, add it to both `pyproject.toml` and
`tests/unit/requirements.txt` (ansible-test reads the latter).

## Guidelines

- Modules are idempotent: look the object up by exact name, compare, and change only what differs.
  Support check mode. Mark passwords and keys `no_log`.
- python-gvm sends the GMP commands; `plugins/module_utils/gmp.py` owns the connection, login and
  lookups. Don't use python-gvm's `TLSConnection`: it sends no SNI and doesn't verify certificates.
- Every module change comes with tests for: create, re-run without change, modify, delete, check mode,
  and clear error messages.
