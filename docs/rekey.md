# Rotating the vault password

How `pilfer rekey` changes the password of every vault in a tree. Back to the [README](../README.md).

`pilfer close` is not password rotation: it refuses a different password than the one used for `open`. `pilfer rekey` rotates every vault target in the current directory and its subdirectories, including inline `!vault` values.

## Commands

```bash
# Plan / decrypt-check only
pilfer rekey \
  --old-vault-password-file ~/.ansible-vault/.vault-file \
  --new-vault-password-file /tmp/new-vault-pass \
  --dry-run

# Re-key ciphertext (prompts: type REKEY). Inline values included by default.
pilfer rekey \
  --old-vault-password-file ~/.ansible-vault/.vault-file \
  --new-vault-password-file /tmp/new-vault-pass

# After 100% success, optionally archive the old password file and install the new
# one at the old path (chmod 600):
pilfer rekey ... --rotate-password-file
```

Prefer `--dry-run` first.

## Rotating the password file

`--rotate-password-file` keeps the old password in `<file>_old` (mode 0600). Delete it, or move it out of the tree, once nothing needs it. It needs a plain password file on each side: not vault-encrypted, not a script. Before it rewrites anything, it also refuses:

- a password file that is a symlink
- an existing `<file>_old`
- a password-file directory that is not writable

It is also refused with `--no-include-encrypted-vars`, and when nested git checkouts were skipped, so the live password file is not rotated while ciphertext remains on the old password.

## Passwords

- The old password loads like `open`: `--old-vault-password-file` and `--old-vault-id`, plus Ansible's config.
- The new password comes from the single `--new-vault-password-file` or `--new-vault-id`. `--new-vault-id prompt` asks for it.
- Rekey refuses an old or new password file that is itself a vault in the tree. The new password file can otherwise be vault-encrypted.
- A new label must be ASCII, with no `;`, control characters or surrounding spaces.
- Rekey warns about an `--old-*` flag that decrypts nothing.
- Values keep their vault-id label unless `--new-vault-id` names one.

## What rekey refuses

- A tree encrypted with more than one vault password. Use `ansible-vault rekey` per vault id for that.
- Inline `!vault` values in a form pilfer cannot rewrite, because they would stay on the old password. The forms are listed under [Supported forms](inline.md#supported-forms).
- A whole-file vault whose plaintext holds inline vault values (`!vault` or JSON `__ansible_vault`), which it cannot rotate inside the outer vault. Decrypt it with `ansible-vault`, rekey, and re-encrypt, or move the file out of the tree.
- A whole-file vault with a binary file name, as listed under [Unreadable files](commands.md#unreadable-files).
- A run while a pilfer session is open.

## Scope

- Nested git checkouts are skipped. Run `pilfer rekey` from those directories separately.
- `.ansible/` directories are skipped, at any depth. They hold collections and roles that `ansible-galaxy` or `ansible-lint` installed, whose test fixtures can be vaults on other passwords. Rekey the source of an installed collection, not the installed copy.
- Leftover `.pilfer-rekey-*` temp files are never vault targets.

## Passwords held outside a file

Ansible runs a password script, so the password lives somewhere else, such as a keyring. Change it there instead. With `pilfer-vault-keyring-client`, rekey to a typed password while the keyring still holds the old one, then store the same password over it:

```bash
pilfer rekey --new-vault-id prompt
pilfer-vault-keyring-client --set    # answer y to replace the old password
```

For a labelled source, name the label on both: `--new-vault-id prod@prompt`, then `--vault-id prod --set`. The files are already on the new password after the rekey, so run `--set` again until it succeeds.

## After a failure

A mid-run failure can leave a split-password tree. Re-run the same `rekey` command to resume; files already on the new password are skipped.
