---
name: pilfer
description: Find, read, create, update, delete, rotate and pipe Ansible Vault secrets (vault.yml and other $ANSIBLE_VAULT files, inline !vault values) in a project that has pilfer installed, without writing plaintext to disk or into your output. Use for any task that touches a vault value - which file holds a key, showing, printing, checking or passing a secret to a command, or adding, changing or deleting one. Also use when asked for a password, token or key in an Ansible project, before searching files for it.
paths:
  - "**/ansible.cfg"
  - "**/*.yml"
  - "**/*.yaml"
  - "**/group_vars/**"
  - "**/host_vars/**"
---

# pilfer

pilfer edits Ansible Vault files. Use it for every vault task. Do not run `pilfer open`, `pilfer close`, `ansible-vault view`, `ansible-vault decrypt` or `ansible-vault edit`: they put plaintext on disk or in your output.

Never read a decrypted file, print a value or put one in a command line, a file you write or your own reply. The one exception is `pilfer get`, below.

## Find a key

To learn which file holds a key or whether a key exists, run `find-keys`. A whole-file vault hides its key names from `grep` and from reading the file.

```bash
pilfer find-keys db_password
pilfer find-keys '*token*'
pilfer find-keys -l '*token*'
pilfer find-keys --json '*token*'
```

`find-keys` prints file paths and key names, never values. Quote globs so the shell leaves them alone.

- A pattern matches the whole key name; `*` and `?` are wildcards and `[` is literal (`--path 'users[0].*'` matches `users[0].name`). Use `-E` for character classes.
- `-E` takes regular expressions that match anywhere in the name (anchor with `^...$`), `-i` ignores case, `--path` matches the full path such as `aws.prod.secret_key`.
- With no pattern it lists every key.
- `-l` prints only file names. It cannot be combined with `--json`.
- `--json` prints one object per line: `file`; `key`, the last name; `path`, the names and list indexes from the file root; `kind`, `file` or `inline`; `open`, true when read from an open session (one in this directory, or one opened in another directory whose `*.pilfer-open` file sits beside the file); `vault_id`, `default` for no label.
- Text output escapes characters Python treats as non-printable; `--json` uses JSON escapes.
- Keys that are inline `!vault` values are skipped unless you pass `--include-encrypted-vars`. Inline values are read only from `.yml`, `.yaml`, `.json` and extensionless files; a whole-file vault can have any name. `get`, `update` and `delete` read an inline value in a file of another name when you name it with `--file FILE`.
- Exit status: 0 a key matched, 1 none matched, 2 an error. With `--json` an error also prints a last line `{"error": ..., "code": ..., "files": [...]}`; `code` says which error (`no_password`, `error`, ...). An unreadable possible vault file, or a directory that could not be listed, is an error (exit 2); unreadable non-vault files only warn (a file over 64 MiB counts as unreadable only if its first 64 MiB holds `$ANSIBLE_VAULT;` or a pilfer marker). A vault header is recognised by `$ANSIBLE_VAULT` alone, as Ansible does. It exits 141 if its output pipe closes early.
- With `--include-encrypted-vars`, `find-keys` warns about `!vault` values other than `key: !vault |` blocks: list items, flow values, `|-`, `|+` and `>` blocks, and JSON `__ansible_vault` values; their keys are not searched. `rekey` refuses while any exist, and refuses a whole-file vault whose plaintext holds inline vault values. It does not rekey `key: !vault |` blocks in a file of another name (a README, a `.txt`); it prints a note naming those files, so tell the user if one holds real values.
- The tree walk skips nested git checkouts and directories named `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `.vault` and `.ansible`. `.ansible/` holds installed collections and roles, whose test fixtures can be vaults on other passwords; their keys are never found, and they do not make `get`, `update` or `delete` refuse. Name such a file with `--file FILE` to read it.
- A whole-file vault with a binary file name (`.zip`, `.tar.gz`, `.bin`, `.db`, ...) is not rekeyed: `rekey` refuses while one is in the tree (use `ansible-vault rekey` or move it out), and `find-keys` and `open` warn. Symlinks are not followed, so `rekey` misses a vault reached only through a symlink to outside the tree.

## Add or change a value

Pipe the new value on stdin from a password manager or a generator.

```bash
bw get password NAME | pilfer update db_password
openssl rand -base64 32 | pilfer create group_vars/all/vault.yml new_password
```

- `pilfer update KEY` finds the file that holds KEY and replaces the value.
- `pilfer create FILE KEY` adds a new key to one whole-file vault, and refuses a key that exists in it (exit 8). Missing mappings along the path are created. It looks only in FILE, so run `pilfer find-keys --path KEY` first. Without `--path`, a pattern is compared with the last name only, so `aws.prod.token` matches nothing.
- `pilfer set FILE KEY` does either: it adds the key, or overwrites its value without asking. Use `create` or `update` when you know which one the user means, and `set` only when both are right, as in a script that runs again.
- Add `--dry-run` first. It never reads stdin, writes nothing and prints `would update` or `would add`. An agent never passes VALUE, so the dry run checks the file and key path only and prints `The value was not checked: stdin was not read.`
- Writing the value that is already stored prints `unchanged` and leaves the file alone, so repeating a write is safe.
- Piped input loses one trailing newline.
- Exit status for `set`, `create` and `update`: 0 done or unchanged, 1 refused or failed, 2 usage error, 3 no vault password, 4 the file is open in a session; `create` also 8 the key exists; `update` also 5 key not found, 6 key in several files. `get` and `delete` use the same numbers as `update`.
- With `--json`, `set`, `create` and `update` print one object: `file`, `key`, `action` (`added`, `updated` or `unchanged`), `dry_run`, `value_checked`. A failure prints `{"error": ..., "code": ..., "files": [...]}` on stdout instead: `code` is `ambiguous_key` (and `files` lists the copies), `key_not_found`, `key_exists`, `session_open`, `no_password`, `usage` or `error`. It never holds a value.
- Do not pass the value as an argument: pilfer warns, because it shows in `ps` and shell history. If the user gives you a value in chat, ask them to pipe it themselves.

`update` replaces only a single (scalar) value; a mapping or list is refused. `set`, `create` and `update` refuse a key path that touches a YAML anchor, alias or `<<` merge, in whole-file vaults and inline `!vault` files alike; edit those in a `pilfer open` session, which you must not run, so tell the user.

Key paths use Jinja syntax: `db_password`, `a.b.c`, `users[0].password`, `a['dotted.key']`. `find-keys` can print a path starting with `[N]` for a file whose top level is a list; `set`, `create`, `update` and `delete` refuse those (tell the user to edit it in a `pilfer open` session).

`update` errors:

- The key is in several files (exit 6): it lists them. Repeat with `--file FILE`.
- The key does not exist (exit 5): `update` never creates one. Run `pilfer create FILE KEY`. When a file could not be read it exits 1 instead, because that file may hold the key: do not create it then.
- stderr says `its keys are not searched`: that `.yml`, `.yaml` or `.json` vault decrypts but is not valid YAML, so a key that looks missing may be in it. Do not create the key: tell the user which file is broken. `find-keys`, `delete` and `get` print the same warning.
- The key exists only as an inline `!vault` value (exit 5): add `--include-encrypted-vars`.
- A file could not be read or decrypted, or a directory listed, and might hold the key: `update`, `delete` and `get` refuse and name it. If the key was found in one readable file, the refusal names that file and ends with the command to run, such as `pilfer update --file group_vars/all/vault.yml db_password`. Use it when that file holds the copy the user means; otherwise tell the user. With matches, `find-keys` exit 2 adds the same advice.
- The file is open in a session (exit 4): see below.

## Delete a key

```bash
pilfer delete --dry-run old_api_token
pilfer delete old_api_token
```

Delete a key only when the user asked for that key to go. `delete` does not ask first and pilfer keeps no copy, so before the real run:

- Run `--dry-run`. It prints `would delete KEY in FILE` and writes nothing.
- Search the project for uses of the key name, and tell the user if something still reads it.
- Check that git holds the value: `git ls-files FILE` must print the file (an ignored or untracked one prints nothing) and `git status --short FILE` must print nothing. Otherwise the value may not be recoverable: tell the user and wait.

`delete` finds the key as `update` does: same `--file`, `--include-encrypted-vars`, vault options and refusals. It differs in these ways:

- It deletes one single value, multi-line ones included. A mapping or list is refused (exit 1): delete its keys one at a time, and only those the user named. A list item (`users[0]`) is refused, and so is a key in a flow mapping (`{a: 1}`): tell the user to edit it in a `pilfer open` session.
- The last key of a mapping leaves `aws: {}` (or `{}` for the whole file). `pilfer create` can add keys to it again.
- Comments beside or inside the value go with it, uncounted. Comment lines above the key stay. `delete` says how many there are, without printing them. Pass that on to the user: a comment can hold an old value, and only they can edit it.
- With `--json` it prints `file`, `key`, `action` (`deleted`, for a dry run too), `dry_run` and `comment_lines_above`.

## Pipe a value into a command

`pilfer get` prints one value. Pipe it into the command that needs it, never anywhere you can see it:

```bash
pilfer get db_password | some-command
```

When the command reads the value from an environment variable, set it from the pipe, for that command only:

```bash
pilfer get db_password | { IFS= read -r -d '' DB_PASSWORD; export DB_PASSWORD; ./deploy.sh; }
```

Join these with `;`, not `&&`: `read` returns 1 at the end of input even when it read the value. `read -d` needs bash or zsh; in plain `sh`, run the line with `bash -c`.

- Never pass `--show`, never redirect it to a file, never put it in a command-line argument or `$(...)`, never `export` it in your own shell, and never pipe it into anything that prints it (`cat`, `echo`, `tee`, `head`, a pager) or into your own output.
- To read its error messages, send stderr to a file: `pilfer get KEY >/dev/null 2>err.txt`, or run the line under `bash -c`. Never `pilfer get KEY 2>&1 >/dev/null | ...` in zsh: zsh's MULTIOS sends stdout into the pipe as well as to `/dev/null`, so the value is printed.
- Never use it to "check" a value. To see whether a key exists, use `find-keys`.
- It finds the key as `update` does (same `--file`, `--include-encrypted-vars` and vault options, and the same refusals), so use `find-keys` first if you do not know the file.
- On a terminal it refuses to print. Piped, it writes the exact value with no trailing newline. It prints only a string, number or boolean; a mapping, list, null or empty string is refused (exit 1). A string prints as its exact text, a number or boolean as YAML writes it (`5432`, `true`).
- If the command it feeds needs the value in an argument or a file, tell the user instead of working around it.

## When the user wants to see a value

Never print it, and do not suggest `ansible-vault view`. Find the key with `find-keys`, then tell the user to run one of these in their own terminal:

```bash
pilfer get --show db_password      # prints it on their screen
pilfer get db_password | pbcopy    # puts it on the clipboard (macOS)
```

Run `pilfer get KEY | pbcopy` yourself only when the user asks you to put the value on the clipboard. Then say that clipboard managers can keep a copy.

## Sessions

`pilfer status` says whether a session holds plaintext on disk. It finds the session in the current directory, else the nearest one above it (run from a subdirectory), and also lists files under the current directory that a session opened in another directory left open. `--json` prints `open`, `incomplete`, `orphaned`, `root`, `files` and `elsewhere`. `root` is the session's directory, or null. `elsewhere` lists `{file, root}` for each such file; `root` is null when no session list owns it. Plaintext is on disk when `files` or `elsewhere` is not empty or `orphaned` is true; `open: true` with both empty means nothing holds plaintext. `orphaned` is true when `.vault/` backups or a `*.pilfer-open` file are left with no session list to close them. It needs no password and prints no values.

If a session is open, tell the user. Do not run `pilfer close` unless they ask. `set`, `create`, `update`, `delete` and `get` refuse files that are open, including ones another session opened.

## Vault password

There is no terminal. `-J` and `--vault-id LABEL@prompt` fail at once instead of waiting. So does `ask_vault_pass` set in `ansible.cfg` or `ANSIBLE_ASK_VAULT_PASS`, whatever flags you pass: tell the user to turn it off.

- Use `-p FILE` or `--vault-id LABEL@FILE`, as separate words: `set`, `create` and `update` refuse the attached form `-pFILE`.
- Without either, pilfer uses `vault_password_file` or `vault_identity_list` from `ansible.cfg` or the `ANSIBLE_VAULT_*` variables.
- Then it tries `~/.ansible-vault/.vault-file`, `.vault_password`, `vault_password_file` and `../../vault_password_file`, read as plain password files.
- Pilfer loads passwords as `ansible-vault` does, so a `vault_password_file` script named by the project's `ansible.cfg` runs whenever a command needs a password, even with `-p`. Do not run `find-keys`, `get`, `create`, `update`, `set` or `delete` in a clone nobody has reviewed. (`status`, `agent-guide` and `completion` load no password.)
- If none exists, ask the user for one. Do not guess a path or write a password to disk. A command that loads no password exits 3 (`find-keys` and `status` exit 2, with code `no_password` under `--json`).

## Rotate the vault password

`pilfer rekey` changes the password of every vault file in the tree. Run `pilfer rekey --dry-run --old-vault-password-file OLD --new-vault-password-file NEW` and show the user the plan. A real run needs `--yes` because the confirmation prompt needs a terminal. Run it only when the user asks.

To rotate a single secret, use `pilfer update`.

## Other commands

```bash
pilfer --help
pilfer COMMAND --help
```
