# Agent guidelines

## Keep the agent guide current

`pilfer/agent_guide/SKILL.md` is what `pilfer agent-guide` prints, and coding agents follow it as written. A change that alters anything the guide says updates the guide in the same merge to `master`: a command or option, a refusal, an exit status, a message it quotes, which files are read, how the password is found.

Check the guide before every merge, bug fixes included. 3.2.2 narrowed which files inline values are read from and shipped with a guide that still described the old behaviour.

- On a pull request, the `Agent guide reminder` job in `ci.yml` prints a warning when `pilfer/*.py` changed and the guide did not. It is a prompt to check, never a failure: most code changes need no guide change.
- A direct push to `master` gets no reminder, so check by hand.
- `tests/test_agent_guide.py` only checks that every command the guide names exists. It cannot tell whether the prose is still true.
- The guide reaches `pilfer agent-guide` users with a release (see "Releasing" in `.github/workflows/README.md`), so a guide change is worth a patch release.

## Working here

- Tests: `cd tests && python run_tests.py` (unittest; pytest is not a dependency). The keyring tests need the `keyring` extra.
- Type check: `ty check` from the repo root (pinned in `requirements-dev.txt`; it finds `.venv` itself). CI fails on any error. Fix the type rather than add a `# ty: ignore`; an ignore names its rule and says why, as in `vault_secrets.py`.
- Do not use `uv run` in this repo: it writes an untracked `uv.lock`.
- Read-only reviewers run `cd tests && ../.venv/bin/python run_tests.py </dev/null`. `uv run pytest` created an untracked `uv.lock` in a read-only review, and neither `--frozen` nor `--no-sync` fixes it. After a review, check `git status --short`.
- pilfer leaves nothing behind. Keep cleanup code (temp files, `.vault/` pruning) when simplifying, and make new temp files clean up after themselves on error paths too.
- Never print a secret value in a message, a test failure or a log.
