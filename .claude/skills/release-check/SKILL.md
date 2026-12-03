---
name: release-check
description: Checklist before releasing sabuhish.openvas to Ansible Galaxy or making the GitHub repo public. Use when preparing a version, a release, or a visibility change.
---

# Release check for sabuhish.openvas

Go through every step and report each one as passed, failed or skipped. Never publish, push, tag or
change repository visibility yourself. The user does that after reading the report.

## 1. Permission
- Remind the user to confirm with their employer that publishing this personal project is OK. Don't
  continue until they confirm.

## 2. Nothing private or company-specific
- Only look at what git tracks: `git ls-files` and `git log -p`. Other files in the folder are private.
- Search the code and the full history for: hostnames, IP addresses, email addresses, company or team
  names, ticket numbers, credential names, inventory group names, internal paths (`/Users/...`,
  `/home/...`), and keys or certificates (`BEGIN .* PRIVATE KEY`, `BEGIN CERTIFICATE`).
- Show commit author names and emails (`git log --format='%an <%ae>' | sort -u`) so the user can see
  what becomes public.
- Anything found in history (not only in current files) needs the user's decision. Don't rewrite
  history yourself.

## 3. Quality
```bash
PYTHONPATH=.collections .venv/bin/python -m pytest tests/unit -q
.venv/bin/ansible-test sanity --venv --python 3.12
.venv/bin/ansible-test units --venv --python 3.12
```
- All must pass. The GitHub Actions run on the release commit must pass too (`gh run list`).
- Run `/security-review` on the changes since the last release.

## 4. Version and changelog
- `galaxy.yml` `version` follows semver: patch for fixes, minor for new modules or options, major for
  breaking changes. Before 1.0.0, breaking changes go in minor versions and the changelog says so.
- Changelog: `antsibull-changelog release` turns `changelogs/fragments/` into `CHANGELOG.md`. Every
  user-visible change since the last release has a fragment.
- README lists every module, and the supported ansible-core / Python / GMP versions are correct.

## 5. Build and inspect
```bash
.venv/bin/ansible-galaxy collection build --force
tar -tzf sabuhish-openvas-<version>.tar.gz
```
- List the tarball contents and check that only `plugins/`, `meta/`, `docs`, README, LICENSE,
  CHANGELOG, `galaxy.yml`-generated files and `tests/` are inside. No `.claude/`, `.venv/`, keys or
  stray files.
- Install it into a temporary path and run `ansible-doc` on one module to confirm it loads.

## 6. Hand over
Report the results, then give the user the exact commands to run themselves: commit, tag
(`git tag v<version>`), push, and `ansible-galaxy collection publish` (or the GitHub release workflow
once it exists).
