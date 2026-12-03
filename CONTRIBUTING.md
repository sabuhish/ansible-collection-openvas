# Contributing

## Set up

Ansible only finds a collection whose folder path ends in `ansible_collections/<namespace>/<name>`,
so clone it like this:

```bash
git clone https://github.com/sabuhish/ansible-collection-openvas.git ansible_collections/sabuhish/openvas
cd ansible_collections/sabuhish/openvas
python3.12 -m venv .venv
.venv/bin/pip install ansible-core pytest -r tests/unit/requirements.txt
```

If your clone lives somewhere else, create that path with a symlink instead (`.collections/` is git-ignored):

```bash
mkdir -p .collections/ansible_collections/sabuhish
ln -s ../../.. .collections/ansible_collections/sabuhish/openvas
```

## Running tests

The unit tests run python-gvm and our connection code against a fake gvmd
(`tests/unit/fake_gvmd.py`) on a temporary unix socket or a TLS port on localhost. They never connect
to a real gvmd.

Quick run with pytest, from the collection folder:

```bash
PYTHONPATH=../../.. .venv/bin/python -m pytest tests/unit    # cloned into ansible_collections/...
PYTHONPATH=.collections .venv/bin/python -m pytest tests/unit  # using the symlink
```

The same tests and the sanity checks the way CI runs them (from inside `ansible_collections/sabuhish/openvas`;
ansible-test only sees files tracked by git, so `git add` new files first):

```bash
.venv/bin/ansible-test units --venv --python 3.12
.venv/bin/ansible-test sanity --venv --python 3.12
```

## Guidelines

- Modules are idempotent: look the object up by exact name, compare, and change only what differs.
  Support check mode. Mark passwords and keys `no_log`.
- python-gvm sends the GMP commands; `plugins/module_utils/gmp.py` owns the connection, login and
  lookups. Don't use python-gvm's `TLSConnection`: it sends no SNI and doesn't verify certificates.
- Every module change comes with tests for: create, re-run without change, modify, delete, check mode,
  and clear error messages.
