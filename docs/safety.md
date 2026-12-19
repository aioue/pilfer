# Safety

What pilfer protects against, behaviours that can surprise you, and how to recover. Back to the [README](../README.md).

Pilfer fails closed: if it cannot prove a secret is safely re-encrypted or intentionally removed, it keeps the session and the `.vault/` backups and exits non-zero. It does not invent fixes for ambiguous edits.

## Failure modes this protects against

- Silent re-key on `close` with a different password than `open`.
- A double `open` destroying the encrypted backups under `.vault/`. A failed `open` removes only the files it wrote, and `close` never deletes a `.vault` file it did not create.
- Orphan plaintext after deleting the session list (`vaultedFileList.json`). Markers, `.vault/` or `*.pilfer-open` sidecars still block a re-open.
- Stranded plaintext after stripping markers, renaming keys, or relocating secrets, including into comments.
- A copy of an inline value left beside its marked line. If the value as opened, or its new value, also appears elsewhere in the file (a comment, another key), `close` refuses (`cannot close (plaintext copy left)`) rather than encrypt the marked line and publish the copy.
- A crash mid-decrypt leaving unmarked plaintext. Open sidecars are written before plaintext.

## Surprising-by-design behaviours

- **A session belongs to the directory where `open` ran.** `pilfer status` reports sessions above and below the current directory, and `open` refuses while a session elsewhere holds files under the current directory.
- **`close` is progressive.** Files that succeed are encrypted and dropped from the session. Failures stay plaintext until you fix them and retry. It is not an all-or-nothing transaction, so check its exit status. It does not roll back: undoing a file that is already encrypted would mean writing its plaintext back to disk.
- **`close` fails when it cannot clean up.** If it cannot delete a `.vault` backup, a `*.pilfer-open` sidecar or the session list (permissions, a read-only mount), it still encrypts every file, then exits 1 naming what is left. Those files hold no plaintext, but `.vault` holds hashes of the secrets, `status` reports plaintext and `open` refuses until they are gone.
- **Interrupted close retries.** A whole-file target only counts as already done when its working bytes match the open backup, or the file is vault ciphertext decryptable with the session password (not an arbitrary foreign vault blob).
- **Deleting needs an explicit choice.** Removing an inline value on purpose requires `pilfer close --confirm-delete`. So does deleting a whole vault file while it is open.
- **An emptied vault file is refused.** An opened whole-file vault that is now empty (0 bytes) is refused, like an emptied inline value. Put the content back, or delete the file and close with `--confirm-delete`.
- **A file that is gone.** `close` reports `... is gone: it was deleted or moved while open.` If you moved or renamed it, move it back and run `close`. The copy at the new name is plaintext and `close` does not encrypt it. `--confirm-delete` drops the file from the session and says that the moved copy, if any, is still plaintext.
- **Plaintext copies of a secret block close.** A copy of an opened or edited inline value anywhere in the file, comments included, blocks `close` unless the file already held it in plaintext before `open`. A value shorter than 8 bytes counts only as a whole word, so a PIN of `80` is not found in `8080`, but `# old pin: 80` blocks. A longer one counts anywhere, even inside other text.
- **Deleting every record of an open.** If the session list, `.vault/` and every `*.pilfer-open` file are all deleted after a whole-file `open`, nothing says the file was a vault: its plaintext looks like any YAML file, and `open` has nothing to refuse. Do not delete them by hand; follow [Recovery](#recovery). The pre-commit hook below stops the plaintext reaching git.
- **`.gitignore` is not read.** Every command walks ignored files too: a git-ignored file can be a real vault (a local `vault.yml`), and `rekey` must not leave it on the old password. Directories that never hold project vaults are skipped by name instead (below).
- **Lock wait and ctrl-c.** A second pilfer run in the same tree waits for the first and prints `Waiting for another pilfer run (lock <path>)...`. Ctrl-c exits 130. If a session is still open after an interrupted `open` or `close`, pilfer says to run `pilfer close`. After an interrupted `rekey`, re-run the same command to resume. If `<password file>_old` already exists, the rotation finished.
- **Nested git checkouts are skipped.** Run pilfer from those roots if needed.
- **`.ansible/` is skipped.** Like `.git`, `.venv` and `node_modules`, a directory named `.ansible` is not searched by any command, at any depth. Ansible installs collections and roles there (a project-local `collections_path = ./.ansible/collections`, and `ansible-lint`'s project cache), and their test fixtures include vaults on other passwords that would otherwise make `get`, `update` and `find-keys` refuse and `open` and `rekey` fail. `get` and `update` still read a file there named with `--file`.
- **Password check on close.** `close` proves the password by decrypting a `.vault` backup. The session list stores no hash of the password.
- **File modes.** Opened plaintext is `0600`. `close` puts back the mode and group the file had at `open`. `rekey` and `set` keep the file's own. The group is kept only when you are a member of it.
- **Incomplete open.** This is a session list written before a crash, with nothing decrypted. The next `open` clears it only when the listed paths still look like vault ciphertext and there are no backups or sidecars, so you are not told to `close` ciphertext. If the session list remains but files are already plaintext (artifacts deleted), `open` still refuses. A malformed session list entry is reported as damaged.
- **Leftover temp files.** `.pilfer-rekey-*` files (no extension) from a killed run are deleted by the next `open`, `close` or `rekey`, dry runs included. A temp exists only until its rename, so it is never the only copy of anything. One from a killed `open` holds plaintext.
- **`*.pilfer-open` sidecars** sit beside opened files. Whole-file opens have no `# pilfer:vault:` markers.

## Gitignore

```gitignore
vaultedFileList.json
.vault/
**/*.pilfer-open
# Lock file that exists while pilfer works on a vault. Left behind only if pilfer is killed.
**/*.pilfer-lock
# Temp a killed pilfer can leave beside a file. The next open, close or rekey deletes it.
**/.pilfer-rekey-*
# --rotate-password-file leaves the old password here. Add `<your password file>_old`
# if your password file is inside the project.
.vault_password_old
vault_password_file_old
# `pilfer open` puts plaintext at the real path, so an editor's swap, backup and
# undo files beside it hold secrets and outlive `pilfer close`.
*~
.*.sw?
\#*\#
.*.un~
```

The editor patterns cover Vim and Emacs defaults. Check where your own editor writes backups and undo history. A central undo directory is outside the project and is not covered.

## Pre-commit hook

Refuse a commit that turns a vault file into plaintext, or that carries inline-value markers:

```sh
#!/bin/sh
# .git/hooks/pre-commit (chmod +x)
# Refuse a commit that turns a vault file into plaintext.
git diff --cached --name-only --diff-filter=M | while IFS= read -r f; do
  if git show "HEAD:$f" | head -c 14 | grep -q '^\$ANSIBLE_VAULT' &&
     ! git show ":$f" | head -c 14 | grep -q '^\$ANSIBLE_VAULT'; then
    echo "$f was a vault and is staged as plaintext; run pilfer close" >&2
    exit 1
  fi
done || exit 1
# Refuse inline values left open by --include-encrypted-vars.
if git grep --cached -n '# pilfer:vault:' -- '*.yml' '*.yaml' >/dev/null 2>&1; then
  echo "staged files still contain # pilfer:vault: markers; run pilfer close first" >&2
  exit 1
fi
```

The hook compares content, so it still works when the session files are gone. It does not catch a vault that was renamed while open, because git sees a delete and an add.

## Recovery

Match your situation to the first case that fits.

### The session list is present

Fix what `close` reports, then run `pilfer close` again. An error about the session list (damaged, unknown kind, bad path) says how to recover: restore the files from the `.vault/` backups or fix `vaultedFileList.json`, then run `pilfer close`.

### The `.vault/` backups are lost

- A file that is encrypted again (restored from git, or `ansible-vault encrypt`) is cleared from the session by the next `pilfer close`, sidecar included.
- A file that is still plaintext cannot be re-encrypted by `close`. Encrypt it yourself to keep the edits, or restore it from git, then run `pilfer close` again.
  - Whole file: `ansible-vault encrypt FILE`.
  - Inline values: `ansible-vault encrypt_string`, and remove the `# pilfer:vault:` markers.

### The session list is lost, but markers, `.vault/` or `*.pilfer-open` remain

Put `vaultedFileList.json` back if you have it, then `pilfer close`. Otherwise:

1. Encrypt each file again, or restore it from git.
2. Remove any `# pilfer:vault:` markers.
3. Delete the leftover `*.pilfer-open` files and `.vault/`.

Then `pilfer open` works again.

### Everything is lost

`git clean -fdx` during a session removes all session state, because all of it is git-ignored. Pilfer can no longer tell that a session was open. `git status` shows the vault files as modified. Restore or re-encrypt them. The [pre-commit hook](#pre-commit-hook) catches this.
