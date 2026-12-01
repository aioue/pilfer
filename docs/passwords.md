# Vault passwords

How pilfer finds vault passwords, and how to keep one in the system keyring. Back to the [README](../README.md).

## Loading order

Pilfer loads vault passwords with Ansible's own code, the same call `ansible-vault decrypt` makes. Sources load in this order:

1. `vault_identity_list` from Ansible's config
2. `--vault-id`
3. `-p`
4. `vault_password_file` from the config
5. the `-J` prompt

The config is found as Ansible finds it: `ANSIBLE_CONFIG`, `./ansible.cfg`, `~/.ansible.cfg`, `/etc/ansible/ansible.cfg`. The `ANSIBLE_VAULT_*` environment variables override it.

An executable password file is run and its output is the password, as in [storing passwords in third-party tools](https://docs.ansible.com/projects/ansible/latest/vault_guide/vault_managing_passwords.html#storing-passwords-in-third-party-tools-with-vault-password-client-scripts). A script named `*-client` is passed `--vault-id`. Each command runs a script once.

```bash
pilfer open --vault-id dev@~/.local/bin/pilfer-vault-keyring-client --vault-id prod@prompt
```

`close` and `pilfer set` encrypt each value with the password that decrypted it, under its existing vault-id label, as `ansible-vault edit` does. A tree on several vault ids opens and closes in one session, and `close` needs every password that `open` used.

## Wrong passwords

Ansible loads the config's `vault_password_file` even when `-p` or `--vault-id` is given, so a wrong `-p` does not fail by itself.

- `open` and `set` warn when a password you passed decrypts none of the files.
- `close` refuses a password that decrypts none of the session's backups when it could be a rotation: an unlabelled `-p`, `-J` or default-id source, or a `--vault-id` whose label a backup in the session carries.
- A labelled `--vault-id` whose label no backup carries gets a warning.
- `close` never changes a file's password; `pilfer rekey` does.

## Fallback paths

When neither the flags nor Ansible's config name a source, pilfer tries these, in order: `~/.ansible-vault/.vault-file`, `.vault_password`, `vault_password_file`, and finally `../../vault_password_file`. These are read as plain password files and never run. Only a source named by a flag or `ansible.cfg` can be a script.

## Security

Because pilfer loads passwords as `ansible-vault` does, a `vault_password_file` script named by the project's `ansible.cfg` runs whenever a command needs a password, even with `-p`. In a repo you did not write, read `ansible.cfg` first or point `ANSIBLE_CONFIG` at a file you trust.

## Passwords in the system keyring

`pilfer-vault-keyring-client`, installed with pilfer, is a client script that reads the vault password from the system keyring: the macOS Keychain or Secret Service on Linux. Ansible runs it like any client script, so `ansible-playbook` and `ansible-vault` read the same password. It needs the keyring extra: `pipx install 'pilfer[keyring]'`, or `pipx inject pilfer keyring` for an existing install.

Point the project's `ansible.cfg` at the path `command -v pilfer-vault-keyring-client` prints:

```ini
[defaults]
vault_password_file = ~/.local/bin/pilfer-vault-keyring-client

; Optional. The keyring service defaults to "ansible", the account to your login name.
[vault]
keyname = myproject
username = ops
```

Then, from the project directory so it reads the same `[vault]` settings, store the password:

```bash
pilfer-vault-keyring-client --set
```

### Which service is read

- A labelled source reads the service named by its label. `--vault-id prod@~/.local/bin/pilfer-vault-keyring-client` reads `prod`, and `--vault-id prod --set` stores it.
- An unlabelled source such as `vault_password_file` reads `keyname`. So does a label equal to the default vault id (`default`, or the value of `vault_identity` in `ansible.cfg`).
- A missing password exits 2, which Ansible reports as "did not find a secret".
- `--set` prints the key, user and keyring backend it writes to, and asks before it replaces a stored password.

### Platform notes

- The macOS login keychain is locked in SSH sessions, so the script fails there.
- macOS trusts the Python build that ran `--set` and does not ask again. After a Python upgrade, macOS asks once when the new build first reads the entry. `--set` from the new build replaces it by deleting the old entry with Apple's `security` tool, because macOS refuses the new build's own delete.
- A venv runs its base interpreter, so every script that build runs can read the password. Where that matters, use a Python build you use for nothing else.
- Secret Service has no per-program access: any program in your session can read the entry.

### Coming from `vault-keyring-client.py`

The script is a port of [`vault-keyring-client.py`](https://github.com/ansible-community/contrib-scripts/blob/main/vault/vault-keyring-client.py) from ansible-community. It reads `keyname` for an unlabelled source, where the original looked up a service called `default`. Store a password the original saved there again with `--set`.
