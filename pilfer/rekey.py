# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""pilfer rekey: move every vault in the project from one password to a new one."""

import os
import sys
from dataclasses import dataclass
from pathlib import Path

import ansible.constants as C
from ansible.parsing.vault import VaultLib, VaultSecret, is_encrypted

from pilfer.errors import FIX_AND_RERUN, PilferError, capped, rel_path, safe_multiline, safe_text
from pilfer.inline import (
    block_newline,
    count_vault_values,
    find_inline_vault_spans,
    format_encrypted_block,
    may_hold_vault_value,
    normalize_whole_file_vault,
    splice,
)
from pilfer.open_close import require_round_trip
from pilfer.publish import flush_to_disk, locked_by_path, publish_vault, write_atomic
from pilfer.scan import (
    assert_no_orphaned_open_state,
    describe_inline_other_names,
    describe_skipped_vault_values,
    prepare_project,
    scan_project,
)
from pilfer.session import (
    read_no_follow,
    session_is_open,
    still_holds,
    temp_vault_file_list_path,
    validate_target_path,
)
from pilfer.vault_secrets import (
    VaultSources,
    decrypts,
    encrypt_with,
    is_plain_password_file,
    load_new_secret,
    load_vault,
    single_secret_vault,
    vault_label,
    warn_unused_sources,
)


@dataclass(frozen=True)
class NewSecret:
    """What rekey encrypts with.

    label is the vault-id an explicit --new-vault-id names. None (a password
    file, or an id without a label) keeps each value's own label, where
    ansible-vault rekey would drop it: a dropped label changes which --vault-id
    Ansible matches the file to later.
    """

    secret: VaultSecret
    label: str | None

    def label_for(self, ciphertext: bytes) -> str | None:
        return self.label or vault_label(ciphertext)

    def decrypts(self, ciphertext: bytes) -> bool:
        return decrypts(single_secret_vault(self.secret, vault_label(ciphertext)), ciphertext)


def _rekey_probe_file(
    path: str, kind: str, old_vault: VaultLib, new: NewSecret, include_inline: bool
) -> tuple[str, int, set[bytes]]:
    """Classify a target for rekey resume.

    Returns (status, span_count, old secrets used) where status is
    'needs_rekey' or 'already_new'. The old secrets are the bytes of each
    secret that decrypts a value, so rekey can refuse a tree on several.
    Raises PilferError if neither password decrypts the file cleanly.
    """
    data = read_no_follow(path, "vault file")
    if kind == "inline":
        ciphertexts = [span.ciphertext for span in find_inline_vault_spans(data)]
        if not ciphertexts:
            raise PilferError(f"No inline !vault values found in {rel_path(path)}")
    else:
        ciphertexts = [normalize_whole_file_vault(data)]
    try:
        used = set()
        for c in ciphertexts:
            plaintext, _, secret = old_vault.decrypt_and_get_vault_id(c)
            used.add(secret.bytes)
    except Exception:
        used = None
    # --no-include-encrypted-vars leaves inline values alone, nested ones included.
    if used is not None and kind != "inline" and include_inline and may_hold_vault_value(plaintext):
        # Rekey rotates the outer blob only. Inline values inside the plaintext
        # would stay on the old password while rekey reported success.
        # (A whole-file vault has one ciphertext, so plaintext is its plaintext.)
        nested = count_vault_values(plaintext.decode("utf-8", "replace"))
        if nested:
            raise PilferError(
                f"{rel_path(path)} is a whole-file vault that contains {nested} inline vault "
                "value(s) pilfer cannot rotate inside it. Decrypt it with ansible-vault, "
                "rekey, and re-encrypt it, or move the file out of the tree."
            )
    if used is not None:
        return "needs_rekey", len(ciphertexts), used
    if all(new.decrypts(c) for c in ciphertexts):
        return "already_new", len(ciphertexts), set()
    raise PilferError(
        f"Neither old nor new password can decrypt every vault value in {rel_path(path)} "
        "(mixed or foreign ciphertext)."
    )


@locked_by_path
def _rekey_whole_file(path: str, old_vault: VaultLib, new: NewSecret) -> None:
    data = read_no_follow(path, "vault file")
    normalized = normalize_whole_file_vault(data)
    plaintext = old_vault.decrypt(normalized)
    # encrypt_with reads the result back with the new secret alone.
    new_cipher = encrypt_with(new.secret, plaintext, new.label_for(normalized))
    publish_vault(path, new_cipher, expected=data, action="rekey")


@locked_by_path
def _rekey_inline_file(path: str, old_vault: VaultLib, new: NewSecret) -> int:
    content = read_no_follow(path, "vault file")
    spans = find_inline_vault_spans(content)
    if not spans:
        raise PilferError(f"No inline !vault values found in {rel_path(path)}")
    replacements = []
    plaintexts = []
    for span in spans:
        plaintext = old_vault.decrypt(span.ciphertext)
        plaintexts.append(plaintext)
        new_cipher = encrypt_with(new.secret, plaintext, new.label_for(span.ciphertext))
        replacements.append(
            (
                span.start,
                span.end,
                format_encrypted_block(
                    new_cipher,
                    span.line_prefix,
                    span.body_indent,
                    block_newline(span.encrypted),
                ),
            )
        )
    new_content = splice(content, replacements)
    # Verify before replace: the same spans, in order, each giving back its
    # secret under the new password alone.
    new_spans = find_inline_vault_spans(new_content)
    if len(new_spans) != len(plaintexts):
        raise PilferError(
            f"re-encrypted {rel_path(path)} has a different number of !vault values; unchanged"
        )
    for span, plaintext in zip(new_spans, plaintexts, strict=True):
        require_round_trip(
            single_secret_vault(new.secret, span.vault_id), span.ciphertext, plaintext, path
        )
    publish_vault(path, new_content, expected=content, action="rekey")
    return len(replacements)


def _stat_or_none(path: str | None) -> os.stat_result | None:
    if path is None:
        return None
    try:
        return os.stat(path)
    except OSError:
        return None


def _rotation_paths(old: VaultSources, new: VaultSources) -> tuple[str, str]:
    """The two password files --rotate-password-file swaps, or a refusal.

    Rotation writes the new password into the old file. That needs one plain
    file on each side: a script prints its password from somewhere else (a
    keyring, a password manager), and writing a password over it would replace
    the script with a non-executable file and leave that store unchanged.
    Both files are copied as they are, so both must be plain: a vault-encrypted
    one would be installed as a blob Ansible cannot use as a password.
    """
    old_path, new_path = old.single_password_file, new.single_password_file
    if old_path is None or new_path is None:
        raise PilferError(
            "--rotate-password-file needs exactly one --old-vault-password-file and "
            "one --new-vault-password-file, with no --vault-id or prompt."
        )
    for path, which in ((old_path, "old"), (new_path, "new")):
        if not is_plain_password_file(path):
            raise PilferError(
                f"--rotate-password-file refused: the {which} password file is a script "
                "that Ansible runs, not a file it reads. Change the password where the "
                "script gets it, and rekey without --rotate-password-file."
            )
    _check_rotation_targets(old_path, new_path)
    for path, which in ((old_path, "old"), (new_path, "new")):
        # Core strips the file before it looks for the header (a leading blank
        # line is still a vault), so the test strips it too.
        if is_encrypted(read_no_follow(path, f"{which} password file").strip()):
            raise PilferError(
                f"--rotate-password-file refused: the {which} password file is vault-encrypted. "
                "Rotation copies password files, so both must be plain text."
            )
    return old_path, new_path


def _check_rotation_targets(old_path: str, new_path: str) -> None:
    """Refuse a rotation that cannot finish, before anything is written.

    Rotation is the last step of rekey, after every target is re-keyed, so a
    failure here would leave the tree on the new password and the live password
    file on the old one. A second rotation is the usual case: the first left
    <old>_old. Called before --dry-run returns; the write itself is guarded by
    O_EXCL | O_NOFOLLOW and read_no_follow.
    """
    backup = f"{old_path}_old"
    for path in (old_path, new_path):
        if os.path.islink(path):
            raise PilferError(f"refusing symlink password file: {path}")
    if os.path.lexists(backup):
        raise PilferError(f"Password backup already exists: {backup}. Move it aside first.")
    directory = os.path.dirname(old_path) or "."
    if not os.access(directory, os.W_OK | os.X_OK):
        raise PilferError(f"cannot write the password backup: {directory} is not writable")


def rekey_vault_files(
    old_password_file,
    new_password_file,
    *,
    include_encrypted_vars: bool = True,
    dry_run: bool = False,
    yes: bool = False,
    rotate_password_file: bool = False,
    announce_skips: bool = True,
) -> int:
    """Re-key whole-file and inline vault targets from old password to new.

    Each side is a path or VaultSources. The old side loads like open (with
    vault_identity_list and ansible.cfg's vault_password_file); the new side
    is exactly one source (load_new_secret).
    Does not use an open/close session. Refuses if a session or orphan state exists.
    Resumable: files already decryptable with the new password are skipped.
    Returns number of files rewritten (0 on dry-run / already complete).
    """
    old_sources = VaultSources.of(old_password_file)
    new_sources = VaultSources.of(new_password_file)
    # A leftover temp from a killed open can hold plaintext with markers, which
    # the orphan check below would report. It is never the only copy.
    prepare_project()
    if session_is_open():
        raise PilferError(
            f"Session already open ({temp_vault_file_list_path}). Run 'pilfer close' before rekey.",
            code="session_open",
        )

    if rotate_password_file and not include_encrypted_vars:
        raise PilferError(
            "--rotate-password-file requires inline !vault values to be included "
            "(omit --no-include-encrypted-vars). Otherwise rotating the live "
            "password file would leave inline ciphertext on the old password."
        )
    if rotate_password_file:
        old_path, new_path = _rotation_paths(old_sources, new_sources)

    # A SourceVault, so a flag that decrypts nothing is reported as open does.
    old_vault = load_vault(old_sources)
    old_secrets = old_vault.secrets
    new_label, new_secret = load_new_secret(new_sources, old_secrets)
    # Every loaded old secret, ansible.cfg's included: one equal to the new
    # password would make "already on the new password" true of old files.
    if any(secret.bytes == new_secret.bytes for _id, secret in old_secrets):
        raise PilferError(
            "The new vault password is the same as an old one (from the flags or ansible.cfg)."
        )
    new = NewSecret(new_secret, None if new_label == C.DEFAULT_VAULT_IDENTITY else new_label)

    # One walk: orphan signals and rekey targets. A second scan_project here
    # used to re-read every file in the tree.
    scan = scan_project(
        include_encrypted_vars=include_encrypted_vars, announce_skips=announce_skips
    )
    assert_no_orphaned_open_state(scan)
    # A vault pilfer could not read would stay on the old password while rekey
    # reports success, and --rotate-password-file would then strand it. A whole
    # file vault can be named key.pem or secret.txt, so files that cannot be a
    # vault by name count too: pilfer cannot tell without reading them.
    reasons: dict[str, str] = {}
    for p, reason in scan.unreadable + scan.unreadable_other:
        reasons.setdefault(os.path.relpath(p), reason)
    blocked = sorted(reasons)
    if blocked:
        shown = "\n".join(
            f"  {line}"
            for line in capped(
                [f"{safe_text(p)} ({safe_text(reasons[p])})" for p in blocked], FIX_AND_RERUN
            )
        )
        raise PilferError(
            "Rekey refused: pilfer could not read these files, and one may be a vault "
            "that would stay on the old password:\n"
            f"{shown}\n"
            "Fix the permissions or size, or move it out of the tree."
        )
    if scan.skipped_vault_values:
        raise PilferError(
            f"Rekey refused: {describe_skipped_vault_values(scan)}. They would stay on the "
            "old password. Rewrite them as `key: !vault |` blocks, rekey them with "
            "ansible-vault, or move the file out of the tree, first."
        )
    if scan.inline_other_names:
        # A note, not a refusal: a README quoting an example is common. Real
        # values in such a file would stay on the old password, so say so.
        print(f"ℹ️  {describe_inline_other_names(scan)}")
    targets = scan.targets
    if not targets:
        print("No vault files found in current directory tree.")
        return 0

    # A password file that is itself a target would be re-keyed under the
    # password it holds: the new password would then exist only encrypted with
    # itself. The files are the ones that loaded (so ansible.cfg's count), and
    # are compared by device and inode: "~", "$VAR" and a different-case
    # spelling on a case-insensitive disk all name the same file.
    target_stats = [st for st in (_stat_or_none(entry["path"]) for entry in targets) if st]
    for which, secrets in (("old", [sec for _id, sec in old_secrets]), ("new", [new_secret])):
        for secret in secrets:
            info = _stat_or_none(getattr(secret, "filename", None))
            if info and any(os.path.samestat(info, target) for target in target_stats):
                raise PilferError(
                    f"the {which} password file is a vault in this tree; move it out first."
                )

    cwd = Path.cwd().resolve()

    plan = []
    used_secrets: set[bytes] = set()
    for entry in targets:
        path = entry["path"]
        kind = entry.get("kind", "file")
        validate_target_path(path, cwd)
        status, span_count, used = _rekey_probe_file(
            path, kind, old_vault, new, include_encrypted_vars
        )
        plan.append((path, kind, span_count, status))
        used_secrets |= used

    if used_secrets:
        # Another source (ansible.cfg's password, say) may have done the work.
        # Skipped when every target is already on the new password: then no old
        # flag decrypted anything, and that is not a mistake in the flags.
        warn_unused_sources(old_vault, "the files to rekey")
    if len(used_secrets) > 1:
        raise PilferError(
            f"Rekey refused: the targets are encrypted with {len(used_secrets)} different "
            "vault passwords. pilfer rekey moves a tree from one password to a new one; "
            "rekey a tree on several vault ids with ansible-vault rekey per id."
        )
    # The file being rotated must hold the password the tree is on, not one
    # that ansible.cfg or vault_identity_list loaded alongside it.
    # _rotation_paths allowed exactly one -p and no --vault-id/-J, so the
    # explicit sources are that one file, already loaded.
    own = old_vault.explicit[0].secret if rotate_password_file else None
    if rotate_password_file and used_secrets and (own is None or used_secrets != {own.bytes}):
        raise PilferError(
            "--rotate-password-file refused: the targets are not encrypted with the "
            "password in --old-vault-password-file."
        )
    # Before the dry run returns, like the checks above, so a dry run never
    # passes a rotation the real run refuses.
    if rotate_password_file and scan.nested_skipped:
        raise PilferError(
            "--rotate-password-file refused: nested git checkout(s) were skipped "
            f"({len(scan.nested_skipped)}). Rekey those trees first or omit "
            "--rotate-password-file so the live password file is not rotated "
            "while nested vault ciphertext remains on the old password."
        )

    to_write = [p for p in plan if p[3] == "needs_rekey"]
    already = [p for p in plan if p[3] == "already_new"]
    whole = sum(1 for _, k, _, _ in plan if k == "file")
    inline_files = sum(1 for _, k, _, _ in plan if k == "inline")
    values = sum(n for _, k, n, _ in plan if k == "inline")
    print(
        f"ℹ️  Rekey plan: {len(plan)} file(s) "
        f"({whole} whole-file, {inline_files} inline file(s), {values} inline value(s)); "
        f"{len(to_write)} to rewrite, {len(already)} already on new password"
    )
    if dry_run:
        for path, kind, n, status in plan:
            tag = "skip" if status == "already_new" else "rewrite"
            print(
                f"  - [{kind}/{tag}] {safe_text(rel_path(path))}"
                + (f" ({n} values)" if kind == "inline" else "")
            )
        print("Dry run only - no files written.")
        return 0

    if not to_write:
        print("ℹ️  All targets already decrypt with the new password; nothing to rewrite.")
        if rotate_password_file:
            _confirm_rekey(yes, action="rotate the vault password file")
            _rotate_password_file(old_path, new_path)
            _log_vault_password_file_rotated()
        return 0

    action = "re-encrypt remaining targets with the new password"
    if rotate_password_file:
        action += " and rotate the vault password file"
    _confirm_rekey(yes, action=action)

    succeeded = []
    failed = []
    for path, kind, _n, status in plan:
        if status == "already_new":
            print(f"⏭️  Already on new password (resume): {safe_text(rel_path(path))}")
            continue
        try:
            if kind == "inline":
                _rekey_inline_file(path, old_vault, new)
            else:
                _rekey_whole_file(path, old_vault, new)
            succeeded.append(path)
            print(f"✅  Re-keyed {safe_text(rel_path(path))}")
        except Exception as exc:
            print(
                f"Failed to rekey {safe_text(rel_path(path))}: {safe_multiline(str(exc))}",
                file=sys.stderr,
            )
            failed.append(path)

    if failed:
        raise PilferError(
            f"Rekey incomplete: {len(succeeded)} rewritten this run, "
            f"{len(failed)} failed, {len(already)} already on new password. "
            "Keep the old password and re-run rekey to resume "
            "(mixed passwords possible until complete)."
        )

    if rotate_password_file:
        _rotate_password_file(old_path, new_path)
        _log_vault_password_file_rotated()

    return len(succeeded)


def _confirm_rekey(yes: bool, *, action: str) -> None:
    """Require interactive REKEY confirmation unless --yes."""
    if yes:
        return
    # input() reads stdin. Piped, that is whatever the pipe holds, so a script
    # could "confirm" by accident; make it say --yes on purpose.
    if sys.stdin is None or not sys.stdin.isatty():
        raise PilferError("Confirmation required: there is no terminal to ask on; pass --yes.")
    try:
        answer = input(f"Type REKEY to {action}: ")
    except EOFError as exc:
        raise PilferError("Confirmation required (non-interactive; pass --yes).") from exc
    if answer.strip() != "REKEY":
        raise PilferError("Rekey aborted (confirmation not matched).")


def _log_vault_password_file_rotated() -> None:
    """Log rotate success without paths (avoids CodeQL taint from password file paths)."""
    print("ℹ️  Vault passphrase file rotation complete.")


def _rotate_password_file(old_path: str, new_path: str) -> None:
    """Archive the old password file as old_path + '_old' and install the new one at old_path.

    Script and vault-encrypted password files were refused up front by
    _rotation_paths.
    """
    backup = f"{old_path}_old"
    new_contents = read_no_follow(new_path, "new password file")
    old_contents = read_no_follow(old_path, "old password file")
    try:
        # O_EXCL so a dangling symlink at the backup path is not created through.
        backup_fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(backup_fd, "wb") as handle:
                handle.write(old_contents)
                handle.flush()
                # Once the replace below lands, this is the only copy of the old password.
                flush_to_disk(handle.fileno())
            # Replace, never rename the live file away first: that left Ansible
            # with no password file if the process was cancelled in between.
            write_atomic(old_path, new_contents)
        finally:
            if still_holds(old_path, old_contents, "password file"):
                # The live file still holds the old password; the backup is a spare
                # copy. Not remove_file: its warning would print a password-file
                # path, which CodeQL reports as logging sensitive data.
                try:
                    os.remove(backup)
                except OSError:
                    pass
    except OSError as exc:
        # The tree is already re-keyed, so say how to recover. Only strerror: str(exc)
        # would print the password-file path (see _log_vault_password_file_rotated).
        if still_holds(old_path, old_contents, "password file"):
            raise PilferError(
                "The files were re-keyed to the new password, but the vault password file "
                f"was not rotated (it still holds the old password): {exc.strerror}. "
                "Re-run the same rekey command to retry the rotation."
            ) from None
        # write_atomic's directory fsync failed after os.replace: the new password
        # is live and the kept _old backup would make a re-run refuse.
        raise PilferError(
            "The files were re-keyed and the vault password file now holds the new "
            f"password, but syncing it to disk failed: {exc.strerror}. The old password "
            "is in the _old backup beside it."
        ) from None
