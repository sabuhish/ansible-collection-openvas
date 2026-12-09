---
name: new-module
description: Recipe for adding a module to the sabuhish.openvas collection (target, port_list, task, schedule, credential, info, ...), so every module is built, tested and documented the same way. Use when starting a new module or adding an option to one.
---

# Adding a module to sabuhish.openvas

Follow these steps in order. If a module already exists (start with `plugins/modules/target.py`),
copy its structure. Don't invent a new pattern.

## 1. Know the GMP side first
- Find the python-gvm commands for the object: `get_<kind>s`, `create_<kind>`, `modify_<kind>`,
  `delete_<kind>`. Check their arguments in python-gvm's source for the GMP version we support (22.4+).
- List which fields gvmd lets you change after creation, and which need delete plus recreate.
- List references to other objects (credential, port list, scan config, scanner, schedule) and resolve
  them with `gvmd.resolve_id(kind, name_or_id)`.
- Write down anything gvmd might refuse (object in use, status not New) and ask the integration-tester
  agent to confirm it if no one has checked it yet.

## 2. The module file: `plugins/modules/<name>.py`
- Copyright header like the other files. `DOCUMENTATION`, `EXAMPLES`, `RETURN` with
  `extends_documentation_fragment: sabuhish.openvas.gmp`.
- `module = gmp_module(argument_spec, supports_check_mode=True, ...)`. Options: `name` (required),
  `state` (`present`/`absent`, default `present`), then the object's own fields.
- `no_log=True` on every secret (passwords, private keys, passphrases).
- Flow: `find` by exact name → compare wanted vs current → create / modify / delete only what
  differs → `exit_json(changed=..., <kind>=...)`. In check mode, do the lookups but skip writes.
- `state: absent` moves the object to the trash and never empties it. A missing object means
  `changed=False`.
- `gmp.py` lets python-gvm's errors after login pass through. The module catches them itself, around
  the whole session, so the playbook user gets a clean failure instead of a traceback:
  ```python
  try:
      with gmp_session(module.params) as gvmd:
          ...
  except (GmpError, GvmError, OSError) as exc:
      module.fail_json(msg=str(exc), exception=traceback.format_exc())
  ```
  `OSError` covers a dropped TLS connection or timeout, and local file errors. `str(exc)` is the
  real error either way, so nothing gets mislabeled.
- Type hints, no unnecessary comments, short functions.

## 3. Register it
- Add the module name to `action_groups.gmp` in `meta/runtime.yml`, so `module_defaults` with
  `group/sabuhish.openvas.gmp` applies to it.

## 4. Tests: `tests/unit/plugins/modules/test_<name>.py`
- Against `tests/unit/fake_gvmd.py`. Extend the fake for the new commands, as close to real gvmd as
  known.
- Cover the checklist in `.claude/agents/tester.md`: create, re-run unchanged, modify, absent, absent
  when missing, check mode, every error message, partial-name matches, secrets never in output.
- The tester agent can write these. It never changes `plugins/`.

## 5. Docs and changelog
- Ask the documenter agent to check DOCUMENTATION/EXAMPLES/RETURN against the argument_spec and to
  add the module to README.md.
- Add a changelog fragment `changelogs/fragments/<name>.yml` (antsibull-changelog format).

## 6. Check
```bash
make test
make sanity
uv run ansible-doc -M plugins/modules sabuhish.openvas.<name>
```
Then review with pr-review-toolkit (code-reviewer, silent-failure-hunter). Stage the files and suggest
a commit message. The user commits.
