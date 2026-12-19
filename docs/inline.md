# Inline values

How `open` and `close` handle inline `!vault` values, and what `close` refuses. Back to the [README](../README.md).

## Opening inline values

Whole-file vaults are opened by default. Inline `!vault` values are opt-in:

```bash
# Open whole-file vaults AND inline values
pilfer open --include-encrypted-vars

# Edit values in place. pilfer rewrites each !vault block like:
#   db_password: "the-secret"  # pilfer:vault:0
#
# Do NOT remove the `# pilfer:vault:N` comment - close uses it to find
# and re-encrypt each value. Do NOT commit while those markers are present
# (plaintext secrets + session metadata would land in git).

pilfer close   # no flag needed; re-encrypts everything this session opened
```

The `--include-encrypted-vars` flag is only meaningful on `open`. `close` always re-encrypts every session entry, whole-file and inline.

## Supported forms

- Pilfer opens `key: !vault |` blocks.
- Ansible also reads `!vault` values in other forms: list items, flow values, `|-` and `|+` blocks, and JSON `__ansible_vault` values (the format `ansible-inventory` writes). Pilfer does not open or rewrite these, so they stay encrypted. `open` and `find-keys` name the files that have them, and `find-keys` says their keys are not searched.
- A `!vault >` (folded) block is reported the same way. Ansible cannot decrypt it either: folding joins the header and ciphertext lines into one.
- A vault header is recognised by `$ANSIBLE_VAULT` alone, as Ansible does.
- Inline values are read only from `.yml`, `.yaml`, `.json` and extensionless files, so a README that quotes an `ansible-vault encrypt_string` example is left alone. A whole-file vault can have any name.
- `rekey` prints a note naming any other file that holds `!vault` blocks, because it did not rekey them. Rename the file or use `ansible-vault` if they are real.

## How values are read and written

The opened file is YAML, and `close` reads each value with a YAML parser. What you store is what Ansible would read from that line: `'single quotes'`, `"escapes like \u00e9"`, plain text, a `|` block you write yourself, and a comment before the marker all mean what they mean in YAML.

- Every secret opens as one double-quoted line, multi-line ones with `\n` escapes, because nothing an editor does on save can change a quoted line.
- `open` checks that every value reads back exactly before it writes anything, and leaves a file that does not parse as YAML encrypted.
- `close` checks that the re-encrypted file reads back as the file you edited, every value included, before it writes. Otherwise it refuses and leaves your edits and the session in place.

An inline `!vault` value is always a string to Ansible. If you edit `db_port: "5432"` to `db_port: 5432`, `close` stores the string `"5432"` and says so. Convert it where it is used, for example `{{ db_port | int }}`.

## What close refuses

If you strip only the `# pilfer:vault:N` comment and leave the secret, `close` refuses:

```text
⚠️  inventory/group_vars/all/all.yml — cannot close (marker missing)
  Variable:     db_password
  Problem:      # pilfer:vault:0 marker was removed but the secret is still in the file.

  Fix:          restore the marker comment on the value line, then pilfer close
```

If you delete the whole opened variable line (key, value and marker), `close` refuses by default, because a deliberate delete and an accident look the same:

```text
⚠️  inventory/group_vars/all/all.yml — cannot close (secret line deleted)
  Variable:     db_password  (# pilfer:vault:0)
  Problem:      opened inline secret was removed from the file.

  Confirm delete:  pilfer close --confirm-delete
  Undo:            restore the line, then pilfer close
```

`pilfer close --confirm-delete` then prints:

```text
🔍 Detected removal of 1 inline value(s):
  - db_password
```

Renaming the key and dropping the marker is also refused if the secret value is still present in the file, including in comments.

If you keep the marker but leave a copy of the value somewhere else in the file, such as `# old password: ...`, `close` refuses rather than publish the copy. This covers the value as opened and the new value you typed:

```text
⚠️  inventory/group_vars/all/all.yml — cannot close (plaintext copy left)
  Variable:     db_password  (# pilfer:vault:0)
  Problem:      the value as opened also appears elsewhere in the file (a comment, another key), which close would leave in plaintext.

  Fix:          delete that copy, then pilfer close
```

A copy that was in the file in plaintext before `open` does not count, and a value shorter than 8 bytes counts only as a whole word (see [Safety](safety.md#surprising-by-design-behaviours)).
