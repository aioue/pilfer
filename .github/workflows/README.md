# GitHub Actions Workflows

This directory contains automated workflows for the pilfer project.

## Workflows

### `ci.yml` - Quick CI

Fast, essential testing on every push and pull request.

- Python 3.12 on Ubuntu
- Ruff lint (`requirements-dev.txt` pin)
- ty type check (`requirements-dev.txt` pin, settings in `pyproject.toml`)
- Unified test suite
- Standalone `pilfer.py --version` check
- On pull requests, a separate `Agent guide reminder` job warns (never fails) when `pilfer/*.py` changed and `pilfer/agent_guide/SKILL.md` did not; see [`AGENTS.md`](../../AGENTS.md)

### `test.yml` - Comprehensive Test Suite

Thorough validation for larger changes and pre-release checks.

- Matrix of five rows: Python 3.12 with the floors `pyproject.toml` promises (ansible-core 2.21.0, keyring 25.0.0, PyYAML 6.0.1, shtab 1.7.0), 3.13 with ansible-core 2.22, 3.14 and 3.15 with the newest core, and 3.15 on macOS
- The macOS row covers what Linux cannot: the temp directory behind a symlink, `/bin/sh` as bash 3.2 for the pre-commit hook, and the `F_FULLFSYNC` write path
- Ruff lint (`requirements-dev.txt` pin)
- Bandit (`-ll`, fails on medium+; SARIF uploaded to Security)
- Coverage reports uploaded as artifacts

### `codeql.yml` - Code scanning

CodeQL for Python and Actions, as a repo workflow (advanced setup). GitHub's
default setup ignores config files, so it scanned `tests/` and raised an alert
for every fixture that writes a fake password. Default setup must stay off in
Settings > Code security; GitHub refuses advanced-setup results while it is on.

- Runs on push and pull request to main/master, and weekly
- Results appear in the repository Security tab
- Config: [`.github/codeql/codeql-config.yml`](../codeql/codeql-config.yml) (`paths-ignore: tests`)
- Complements Bandit (Python-specific rules) in `test.yml`

### `ansible-next.yml` - Next ansible-core

Runs the tests every week against the newest ansible-core release and the newest beta or release candidate. pilfer calls core's own vault code and sets no upper bound, and nothing else runs unless this repository changes.

- Not a required check and not behind a README badge: a failure is news about ansible-core, and must not block pull requests
- GitHub emails the person who last changed the schedule when a run fails
- GitHub turns a schedule off after 60 days without activity in the repository; turn it back on in the Actions tab

### `bot-pr-merge.yml` - Dependabot merges

Calls the shared [bot-pr-merge](https://github.com/aioue/.github) workflow after CI finishes on a pull request. It merges a Dependabot PR once every check on its head commit has passed. Major updates, and updates with no stated update type, stay for review. After a merge it starts `ci.yml`, `test.yml` and a `release.yml` dry run on master, because GITHUB_TOKEN merges raise no push event.

### `release.yml` - Release and PyPI publish

Runs on version tags (`v*`) and can be dry-run with `workflow_dispatch`.

1. Validates `pyproject.toml`, `pilfer/__init__.py`, and `pilfer.py` versions match the tag
2. Runs the test suite
3. Builds sdist and wheel (`python -m build`, `twine check`, both pinned in `requirements-dev.txt`)
4. Creates a GitHub release with distribution artifacts
5. Publishes to PyPI using trusted publishing (OIDC), from the `pypi` environment

Tag pushes publish. Manual `workflow_dispatch` validates and builds only.

## Dependabot

`.github/dependabot.yml` opens weekly PRs (Mondays 09:00 UTC) for:

- GitHub Actions updates (one grouped PR)
- Python dependencies from `pyproject.toml` and `requirements-dev.txt` (minor/patch grouped separately from major)
- Labels: `dependencies`, plus `github-actions` or `python`
- Cooldown on updates: 7 days for GitHub Actions; for pip, 14 days for major, 7 for minor and 3 for patch bumps
- Security updates remain immediate and are not batched with version updates

## Triggers

| Workflow | Push/PR | Tags | Manual |
|----------|---------|------|--------|
| `ci.yml` | main, master | - | yes |
| `test.yml` | main, master | - | yes |
| `ansible-next.yml` | - (weekly) | - | yes |
| `bot-pr-merge.yml` | after CI on a PR | - | - |
| `codeql.yml` | main, master (+ weekly) | - | - |
| `release.yml` | - | `v*` | yes (dry-run) |

## Releasing

1. Bump the version in all three places:
   - `pyproject.toml`
   - `pilfer/__init__.py`
   - `pilfer.py`
2. Commit and push to `master`
3. Tag and push:

```bash
git commit -am "chore(release): X.Y.Z"
git push origin master
git tag vX.Y.Z
git push origin vX.Y.Z
```

4. The Release workflow creates the GitHub release and publishes to PyPI

### PyPI trusted publishing (one-time setup)

Configure on [pypi.org](https://pypi.org/manage/project/pilfer/settings/publishing/):

| Field | Value |
|-------|-------|
| PyPI project name | `pilfer` |
| Owner | `aioue` |
| Repository | `pilfer` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

The `pypi-publish` job runs in the `pypi` GitHub environment. PyPI accepts a job in an environment when its publisher leaves the environment blank, and refuses a job outside the named environment once the publisher names one. So name it on PyPI only after `release.yml` with the environment is on `master`.

The environment is also where a publish is gated, under Settings > Environments > `pypi`:

- Deployment branches and tags: tags matching `v*` only
- Required reviewers, if a publish should wait for a click

Trusted publishing uses OIDC (`id-token: write`) - no long-lived PyPI API token in secrets. There is no token-based upload path: a release is published only by this workflow, which is also what attaches the attestations.

## Best Practices

### Security

- Minimal `permissions` on each workflow
- Every action pinned to a commit, with its version in a comment that Dependabot reads and updates. A tag can be moved to new code at once; a pin changes only through a Dependabot pull request, after the cooldown. The exception is `aioue/.github`, this account's own workflow (see `bot-pr-merge.yml`)
- PyPI trusted publishing instead of stored API tokens
- Dependabot alerts, security updates, and grouped security PRs
- CodeQL code scanning (`codeql.yml`; GitHub's default setup stays off)
- Bandit in CI with SARIF upload (`test.yml`); config in `pyproject.toml`

### Performance

- Pip dependency caching
- Parallel jobs in the test suite
- Concurrency groups cancel superseded runs

### Reliability

- Version consistency checks before release
- `twine check` on built artifacts
- Matrix testing across Python versions, with the supported ansible-core and keyring floors on the oldest row
- Release artifacts preserved on GitHub

## Local Development

```bash
git clone https://github.com/aioue/pilfer.git
cd pilfer
pip install -e '.[keyring]'
pilfer --help

# Quick test (same as ci.yml)
cd tests && python run_tests.py
```

```bash
# Lint (same pin as ci.yml / test.yml)
pip install -r requirements-dev.txt
ruff check pilfer/ pilfer.py tests/

# Type check (same pin as ci.yml); needs pilfer's dependencies installed, as above
ty check --python "$(command -v python)"

# Security scanning
pip install "bandit[toml,sarif]"
bandit -r pilfer/ pilfer.py -c pyproject.toml -ll

# Release dry-run (build only); requirements-dev.txt pins build and twine
python -m build
python -m twine check dist/*
```

Use [conventional commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`) so release notes stay readable. `./scripts/release-notes.sh` puts the README's `## What's new in X.Y` section above the commit list for any version, and for a new major version appends the `## Upgrading to X.0` section, so write the notes there. It prints nothing extra for a missing section. Run it before tagging.
