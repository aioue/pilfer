# Commands

What each command prints, the JSON shapes, the reasoning behind them, and rules that cross commands. Options, examples and exit statuses are in `pilfer COMMAND --help`. Back to the [README](../README.md).

## open and close

- `open` refuses when a session is open in a parent or child directory and holds files under the current directory: `A session is open in <dir> and holds <files>; run 'pilfer close' there first.`
- A partial `open` says: `Failed to decrypt N of M file(s); K file(s) are open. To open the rest: run 'pilfer close', fix the errors above, then run 'pilfer open' again.`
- `close` run from a directory with no session list names the directory of a session above or below: `No session in this directory; one is open in <dir>: run 'pilfer close' there.`
- Paths in messages are relative to the current directory.
- For a file that is gone, an emptied vault file and lost `.vault/` backups, see [Recovery](safety.md#recovery).
- `close --confirm-delete` on an inline value prints `🔍 Detected removal of 1 inline value(s):` and lists the keys.

## status

`pilfer status` needs no vault password, changes nothing and never prints a value. It reports the session in the current directory, or the nearest one in a directory above it:

```
$ pilfer status
Session open: 2 files hold plaintext. Run 'pilfer close' to re-encrypt them.
  group_vars/all/vault.yml  (whole-file)
  inline.yml  (inline)
```

From a subdirectory the message names the directory, for example `Session open in ../..: 2 files hold plaintext. Run 'pilfer close' there to re-encrypt them.`

It also lists files under the current directory that a session started somewhere else left open:

```
Session open in roles/web: 1 file under this directory holds plaintext. Run 'pilfer close' there.
```

And files with a leftover `.pilfer-open` sidecar and no session list at all:

```
No session list, but 1 file was left open (a .pilfer-open file sits beside it); run 'pilfer open' for recovery steps.
```

The other messages:

```
No session open.
Session open: no files hold plaintext. Run 'pilfer close' to clear it.
Session open, but incomplete: open was interrupted before it decrypted anything. Run 'pilfer close' to clear it.
```

- If `.vault/` holds leftover backups but there is no session list, `status` says so and `--json` sets `"orphaned": true`.
- A file that is encrypted again and whose `.vault` backup is gone is not counted as holding plaintext.
- Running `open` again also clears an incomplete session while the listed files are still ciphertext.
- A damaged session list is an error and exits 2.

`--json` prints one object:

```json
{"open": true, "incomplete": false, "orphaned": false, "root": "/path/to/project", "files": [{"file": "...", "kind": "file"}], "elsewhere": []}
```

- `files` lists the files of the session reported. `kind` is `file` or `inline`.
- `root` is the directory of that session, or null when there is none.
- `elsewhere` lists `{"file": "...", "root": "/dir" or null}` for files under the current directory that another directory's session opened. `root` is null when no session list was found for the file.
- `orphaned` is true when `.vault/` holds backups with no session list, or when an `elsewhere` entry has no root.
- Plaintext is on disk whenever `files` or `elsewhere` is non-empty, or `orphaned` is true.

## find-keys

`pilfer find-keys` prints the file and key name for each match. It never prints a value, a length or a hash. To read a value, see [get](#get).

Text output:

```
group_vars/all/vault.yml: ha_token  (open)
inline/app.yml: db_token  (inline)
t.yml: api_token
```

- `[` in a pattern is literal, so `--path 'users[0].*'` matches `users[0].name`. `-E` patterns match anywhere in the name; anchor with `^...$`.
- `-l` prints only file names and cannot be combined with `--json`.
- Each `--json` line has `file`; `key`, the last name; `path`, the names and list indexes from the file root; `kind`, `file` or `inline`; `open`, true when read from an open session; and `vault_id`, `default` for a file with no label.
- A vault file it cannot read or decrypt is named on stderr and gives exit status 2, even when other files matched. Exit status 141 means its output pipe closed early, as with `| head`. See [Unreadable files](#unreadable-files).
- Text output escapes characters Python treats as non-printable (`\x1b`, U+202E). `--json` uses standard JSON escapes.
- A file left open by a session in another directory is read from its plaintext and tagged `(open)` too. `get`, `update` and `delete` refuse it as open.
- Keys whose value is an inline `!vault` value are skipped unless you pass `--include-encrypted-vars`; they are tagged `(inline)`.

A whole-file vault hides its key names from `grep`. `find-keys` decrypts each file in memory, so it shows those names to anyone who has the password. Pilfer has no value search, because that would let you guess a secret. `pilfer get` reads one value by its exact key name.

`find-keys` can print a path that starts with `[N]` for a file whose top level is a list. `set`, `create`, `update` and `delete` refuse those; edit the file in a `pilfer open` session.

## get

`pilfer get KEY` is for piping a secret into another command, so it never lands in your shell history, a file or a terminal.

- On a terminal it refuses to print and reads no password, because it would show the secret on screen. `--show` overrides this.
- The refusal for a mapping, list, null or empty string does not show the value.
- The value is decrypted in memory only and never written to a file or to stderr.
- `--file`, `--include-encrypted-vars` and the vault options behave as for `update`.

## update

`pilfer update KEY [VALUE]` replaces an existing key in whichever vault file holds it. It never creates a key; use `pilfer create FILE KEY` for that. It replaces only a single (scalar) value.

- A key path that touches a YAML anchor, alias or `<<` merge is refused, in whole-file vaults and in files with inline values alike. Edit those in a `pilfer open` session.
- A file that might hold the key but cannot be read is named in the refusal; see [Unreadable files](#unreadable-files).

## create

`pilfer create FILE KEY` adds a new key to a whole-file vault, and refuses one that exists (exit status 8, `key_exists`).

- A key that exists is never touched, whatever its value: null, a mapping and the value you were about to write included. The check and the write happen under one lock, so two `create` commands cannot both succeed.
- It stops before it asks for a value.
- It looks only in `FILE`. `pilfer find-keys --path KEY` shows whether another file holds the same key.
- Everything else is as for [`set`](#set).

| Command | The key exists | The key is missing |
|---------|----------------|--------------------|
| `create FILE KEY` | refused | added |
| `update KEY` | replaced | refused |
| `set FILE KEY` | replaced | added |
| `delete KEY` | removed | refused |

## set

`pilfer set FILE KEY` adds or replaces a key in a whole-file vault without opening a session. It suits scripts that run again, such as a token rotation. To be told when the key exists already, use [`create`](#create).

- Pilfer creates missing mappings along the path. It refuses a path whose parent is not a mapping, or whose list index is out of range. It adds to an empty `{}`, but to no other flow mapping.
- The value stays in memory and is saved as a string, even if it looks like a YAML boolean or number.
- Replacing an existing scalar preserves any inline comment on its line.
- `!unsafe "0123"`, `!unsafe "yes"` and `!unsafe` dates are stored as plain quoted strings, because Ansible would otherwise retype them.
- Pilfer replaces the file while preserving its mode. Hard links continue to point to the old content.
- If the operation fails, the original ciphertext remains unchanged.
- Piping a value in works with `echo`, because one trailing newline is dropped.

### Set values from Python

Scripts that already hold a secret can use the in-process API to keep it out of command arguments:

```python
from pilfer.vault_set import set_keys

set_keys(path, {key: value}, password_file)
```

- `password_file` can be a password file or script path, a `pilfer.vault_secrets.VaultSources` (password files, vault ids, prompt), or `None` for Ansible's config.
- Ansible reads its config once, when it is first imported, so a script gets the `ansible.cfg` of the directory it imported pilfer from.
- Failures and refusals raise `PilferError`. This includes an unreadable password file when no other source loads, a failing password script and failed encryption.

`replace=False` refuses a key that exists, as `pilfer create` does, and `create=False` one that does not.

To check whether an update can be made before an action you cannot undo, such as minting a token, call `set_keys` with a placeholder value and `check_only=True`. This performs the edit and encryption and writes a temporary ciphertext file beside the vault, but skips the final rename. It can therefore catch problems such as a read-only directory or a full disk.

## delete

`pilfer delete KEY` removes an existing key and its value from whichever vault file holds it. It finds the key as `update` does, with the same `--file` and `--include-encrypted-vars`.

- It does not ask first. `--dry-run` prints `would delete KEY in FILE` and writes nothing. Only git, or another backup, can bring a deleted value back.
- It deletes single values, multi-line ones included. It refuses a mapping or a list, so a short path cannot remove every secret under it, and a list item (`users[0]`), because the items after it would be renumbered.
- It refuses a key in a flow mapping (`{a: 1}`), and a key path that touches a YAML anchor, alias or `<<` merge. Edit those in a `pilfer open` session.
- Comments beside or inside the value, from the key's line to the value's last line, go with it and are not counted. Comment lines above the key stay, because they may describe more than that key, and `delete` says how many there are. It does not print them: in a vault they are secret too.
- The last key of a mapping leaves `{}` (`aws: {}`, or `{}` for the whole file), so a play that reads the mapping does not find null there. `pilfer create` can add keys to it again.
- Before writing, pilfer checks that the rest of the file reads back unchanged, and refuses if it does not.
- An inline `!vault` value is removed without being decrypted, so that needs no vault password unless the tree also holds whole-file vaults to search.

From Python, `pilfer.vault_delete.delete_key(path, key, password_file)` deletes a key from a whole-file vault. `password_file`, `check_only` and the errors are as for [`set_keys`](#set-values-from-python).

## Preview a change, and unchanged values

`--dry-run` on `set`, `create` and `update` runs every check of a real run and stops before writing. It prints `would update KEY in FILE` or `would add KEY in FILE`.

- It never reads stdin, so nothing prompts. A VALUE on the command line is checked too. Without one, pilfer prints `The value was not checked: stdin was not read.`
- It still needs the vault password for a whole-file vault, and it refuses what a real run refuses: a missing file, an ambiguous or missing key, a bad path, a file open in a session.

When the new value equals the stored one, `set` and `update` print `unchanged KEY in FILE` and exit 0 without rewriting the file, with `--dry-run` too. Git sees no new vault blob and the modification time stays. The comparison happens in memory. A plain value and an `!unsafe` one differ, so switching between them counts as a change.

## Without a terminal

Pilfer does not wait for input it cannot get. With no terminal, a command that would have to ask stops at once with an error that names the alternative. `set`, `create`, `update` and `rekey` say what to do in their own help. The rule that crosses commands:

- A password is never read from piped input, so a value piped to `set`, `create` or `update` cannot be taken for one. Use `-p FILE` or `--vault-id LABEL@FILE` instead of `-J` or `--vault-id LABEL@prompt`.

Behaviour at a terminal is unchanged. Piping a value to `set` while typing the password at the terminal still works.

## Unreadable files

Pilfer reads every file in the tree to find vaults. A file that cannot be opened is unreadable, and so is a directory that cannot be listed. A file over 64 MiB is unreadable only if its first 64 MiB holds `$ANSIBLE_VAULT;` or a pilfer marker; otherwise it is skipped as not a vault.

- `rekey` refuses to start if any file is unreadable, whatever its name, and lists up to five.
- `open` warns about up to five, then gives a count. If it found no readable vault, it exits 1 with `No readable vault files found`.
- `find-keys` treats a `.yml`, `.yaml` or `.json` file, or one with no extension, as a possible vault, dotfiles with those extensions included. It names an unreadable one and exits 2. Other files, such as `.env`, only warn.
- `update`, `delete` and `get` refuse when a file they could not read or decrypt might hold the key. When the key was found in one readable file, the refusal names that file and the command that uses it:

  ```
  Error: db_password is in group_vars/all/vault.yml, but may also be in 1 file(s) that could not be read:
    other/vault.yml
  If group_vars/all/vault.yml holds the copy you want, read it with --file (and your other options):
    pilfer get --file group_vars/all/vault.yml db_password
  ```
- `find-keys` still lists the matches it found. When there are any, it adds `pilfer: N file(s) could not be read, so matches in them are not listed; to get, update or delete a key listed above, pass --file FILE`.
- A whole-file vault that decrypts but is not valid YAML has no keys to find. That is normal for a certificate or a config file. When its name ends in `.yml`, `.yaml` or `.json` it is probably broken, so `find-keys`, `update`, `delete` and `get` print a warning that names the file and, where known, the line. The warning does not change the exit status.
- A whole-file vault whose name has a binary suffix (`.zip`, `.tar.gz`, `.bin`, `.db`, ...) is not rekeyed. `rekey` refuses while one is in the tree, and `find-keys` and `open` warn about it. Use `ansible-vault rekey`, or move it out of the tree.
- Symlinks are not followed, so `rekey` does not see a vault reached only through a symlink to outside the tree.
- Directories named `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `.vault` and `.ansible` (installed collections and roles) are not read at all, so a vault there is neither found nor unreadable. See [Safety](safety.md#surprising-by-design-behaviours).

## Exit status and JSON errors

The commands that read or change values exit with a fixed status for each common failure, so a script can act on it without reading the message:

| Status | `--json` code | Meaning | Commands |
|--------|---------------|---------|----------|
| 0 | | Done | all |
| 1 | `error` | Any other failure or refusal | all |
| 2 | `usage` | Bad command line | all |
| 3 | `no_password` | No vault password could be loaded: no source, a prompt with no terminal, a password file or script that failed | `open`, `close`, `rekey`, `get`, `set`, `create`, `update`, `delete` |
| 4 | `session_open` | A pilfer session is open: the file is open (`get`, `set`, `create`, `update`, `delete`), or one is already open (`open`, `rekey`) | `open`, `rekey`, `get`, `set`, `create`, `update`, `delete` |
| 5 | `key_not_found` | The key is in no vault file, or only as an inline value without `--include-encrypted-vars` | `get`, `update`, `delete` |
| 6 | `ambiguous_key` | The key is in several files; pass `--file` | `get`, `update`, `delete` |
| 7 | `no_session` | `close` found no session in this directory | `close` |
| 8 | `key_exists` | The key is in the file already | `create` |
| 130 | `interrupted` | Ctrl-c | all |
| 141 | | The output pipe closed early | `find-keys`, `get` |

A key that is not found while some file could not be read exits 1, not 5: that file may hold it, so a script must not create the key.

`find-keys` and `status` keep their older contract: 2 for any error, and `find-keys` exits 1 when nothing matched. Their `--json` error line carries the code.

With `--json` (`status`, `find-keys`, `set`, `create`, `update`, `delete`), a failure prints one JSON line on stdout instead of the `Error:` message:

```json
{"error": "db_password is in 2 files; pass --file FILE to choose one:\n  a.yml\n  b.yml", "code": "ambiguous_key", "files": ["a.yml", "b.yml"]}
```

- `error` is the message the text view prints. `files` names the files the failure is about, or is empty. Neither ever holds a value.
- It is the last line on stdout. `find-keys --json` may print matches before it, so tell the two apart by the `error` key.
- stdout, not stderr, so that under `--json` stdout is only JSON and a script reads one stream. stderr keeps the per-file warnings in prose.
- `get` has no `--json`: its stdout is the value, and an error there would be fed to the command reading the pipe. Use its exit status, and `pilfer find-keys --json --path KEY` to list the files that hold a key.

`set --json`, `create --json` and `update --json` print one object on success: `{"file": "secrets.yml", "key": "db_password", "action": "updated", "dry_run": false, "value_checked": true}`. `action` is `added`, `updated` or `unchanged`, for a dry run too; `dry_run` true means nothing was written. `value_checked` is false for a dry run that read no value.

`delete --json` prints `{"file": "secrets.yml", "key": "db_password", "action": "deleted", "dry_run": false, "comment_lines_above": 0}`. `action` is `deleted` for a dry run too.

## Shell completion

`pilfer completion` prints the script; save it where your shell looks, then open a new shell. Create the directory first if it does not exist.

```bash
pilfer completion zsh > ~/.zfunc/_pilfer
pilfer completion bash > ~/.local/share/bash-completion/completions/pilfer
```

- zsh: add `fpath=(~/.zfunc $fpath)` above `compinit` in `~/.zshrc`.
- bash: the path above is read by the `bash-completion` package, which stock macOS bash lacks.
- With no shell named, the script is for the shell in `$SHELL`. Other shells than `bash` and `zsh` are refused.
- It completes commands, options and file paths, never key names.

## For AI agents

`pilfer agent-guide` prints a `SKILL.md` that tells a coding agent to find, change and delete secrets with `find-keys`, `create`, `update`, `set` and `delete`, without printing values. It allows agents to use `get` only to pipe a value into another command's stdin or environment, and to tell the user how to see a value themselves.

The guide's `paths` frontmatter is read by Claude Code only. It activates the skill once a session works with an Ansible file (`ansible.cfg`, a `.yml` or `.yaml` file, `group_vars/`, `host_vars/`), so the skill is not listed in projects that have none. Other agents ignore the field and list the skill everywhere it is installed.
