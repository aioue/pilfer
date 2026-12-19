# Security policy

## Report a vulnerability

Report it in private. Do not open a public issue.

- On GitHub: [Report a vulnerability](https://github.com/aioue/pilfer/security/advisories/new).
- Or email github@aioue.net.

Say which pilfer and ansible-core versions you use and how to reproduce the problem. Use a made-up secret and vault password in the report, never a real one.

## Supported versions

Fixes go into the newest release on [PyPI](https://pypi.org/project/pilfer/).

## What counts

pilfer exists to keep vault plaintext and vault passwords out of places they should not be. A report is in scope when pilfer:

- prints a secret value or a vault password in a message, an error or a log
- leaves plaintext on disk after `close` reported success
- reads or writes through a symlink that leads out of the project
- re-encrypts a file with a different password than the one it had, outside `rekey`
- loses or damages a vault file

Not in scope:

- The Ansible Vault format itself (its cipher and key derivation). Report that to [Ansible](https://docs.ansible.com/projects/ansible/latest/community/reporting_bugs_and_features.html).
- A `vault_password_file` script named by a project's `ansible.cfg` running when a command needs a password. pilfer loads passwords as `ansible-vault` does; see [Security](docs/passwords.md#security).
- What someone who already has the vault password can read.
