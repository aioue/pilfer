# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""pilfer open and pilfer close: decrypt the project's vaults in place, then re-encrypt them."""

import json
import os
import re
import sys
from pathlib import Path

import ansible.constants as C
from ansible.parsing.vault import VaultLib

from pilfer.errors import (
    FIX_AND_RERUN,
    PilferError,
    capped,
    rel_dir,
    rel_path,
    safe_multiline,
    safe_text,
)
from pilfer.inline import (
    INLINE_FORMAT,
    MARKER_RE,
    InlineCloseRefusal,
    MarkerMissingSecretPresent,
    SecretCopyLeft,
    SecretLineDeleted,
    decrypt_inline_content,
    find_inline_vault_spans,
    intentional_removal_candidate_names,
    is_whole_file_vault,
    normalize_whole_file_vault,
    recrypt_inline_content,
    unsafe_missing_marker_names,
    var_name_from_prefix,
)
from pilfer.publish import locked_by_path, publish_vault, vault_mode_and_group, write_atomic
from pilfer.scan import (
    assert_no_orphaned_open_state,
    describe_skipped_vault_values,
    prepare_project,
    scan_project,
    sessions_below,
)
from pilfer.session import (
    backup_dir_for,
    backup_lost_but_encrypted,
    encrypted_backup_path,
    ensure_private_dir,
    hash_backup_path,
    inline_meta_path,
    load_session,
    never_opened,
    open_sidecar_path,
    prune_empty_dirs,
    read_no_follow,
    remove_file,
    session_dir_above,
    session_is_incomplete,
    session_is_open,
    sha256_hex,
    still_holds,
    temp_hidden_encrypted_copies_directory_path,
    temp_vault_file_list_path,
    validate_target_path,
    write_open_sidecar,
    write_session,
)
from pilfer.vault_secrets import (
    SourceVault,
    decrypts,
    encrypt_like,
    load_vault,
    vault_label,
    warn_unused_sources,
)

# The way out when .vault/ is lost but the files still hold plaintext. Close
# re-encrypts from the backup (it supplies the vault id and proves the
# password), so without it the user must encrypt by hand or go back to git.
_BACKUP_GONE_FIX = (
    "To keep your edits, encrypt {it} yourself (ansible-vault encrypt FILE; for inline "
    "values, ansible-vault encrypt_string and remove the # pilfer:vault: markers). "
    "Otherwise restore {it} from git. Then run 'pilfer close' again to clear the session."
)


def _emit_warning_block(title: str, detail: str) -> None:
    """Print a fail-closed warning with ⚠️ prefix and paragraph spacing."""
    # One escape layer: callers pass raw text, escaped here once.
    print(f"⚠️  {safe_multiline(title)}", file=sys.stderr)
    print(file=sys.stderr)
    detail = safe_multiline(detail).strip()
    if not detail:
        return
    parts = re.split(r"(?<=\.)\s+", detail)
    for part in parts:
        part = part.strip()
        if not part:
            continue
        print(part, file=sys.stderr)
        print(file=sys.stderr)


def _emit_inline_close_refusal(file_path: str, exc: InlineCloseRefusal) -> None:
    """Print structured inline close errors (marker missing vs secret line deleted)."""
    file_path = safe_text(rel_path(file_path))
    if isinstance(exc, MarkerMissingSecretPresent):
        print(f"⚠️  {file_path} — cannot close (marker missing)", file=sys.stderr)
        print(f"  Variable:     {safe_text(exc.var_name)}", file=sys.stderr)
        print(
            f"  Problem:      # pilfer:vault:{exc.span_id} marker was removed but the "
            "secret is still in the file.",
            file=sys.stderr,
        )
        print(file=sys.stderr)
        print(
            "  Fix:          restore the marker comment on the value line, then pilfer close",
            file=sys.stderr,
        )
        return
    if isinstance(exc, SecretLineDeleted):
        print(f"⚠️  {file_path} — cannot close (secret line deleted)", file=sys.stderr)
        print(
            f"  Variable:     {safe_text(exc.var_name)}  (# pilfer:vault:{exc.span_id})",
            file=sys.stderr,
        )
        print("  Problem:      opened inline secret was removed from the file.", file=sys.stderr)
        print(file=sys.stderr)
        print("  Confirm delete:  pilfer close --confirm-delete", file=sys.stderr)
        print("  Undo:            restore the line, then pilfer close", file=sys.stderr)
        return
    if isinstance(exc, SecretCopyLeft):
        which = "new value" if exc.edited else "value as opened"
        print(f"⚠️  {file_path} — cannot close (plaintext copy left)", file=sys.stderr)
        print(
            f"  Variable:     {safe_text(exc.var_name)}  (# pilfer:vault:{exc.span_id})",
            file=sys.stderr,
        )
        print(
            f"  Problem:      the {which} also appears elsewhere in the file (a comment, "
            "another key), which close would leave in plaintext.",
            file=sys.stderr,
        )
        print(file=sys.stderr)
        print("  Fix:          delete that copy, then pilfer close", file=sys.stderr)
        return
    raise TypeError(f"Unhandled inline close refusal: {exc!r}")


def _span_id_for(var_name: str, span_records: list[dict]) -> int | None:
    for record in span_records:
        if var_name_from_prefix(record["line_prefix"]) == var_name:
            return int(record["id"])
    return None


class NothingOpened(PilferError):
    """decrypt_vault_files opened no file and wrote nothing."""


def _abandon_incomplete_session() -> bool:
    """If session looks like crash-before-decrypt, clear it and return True."""
    if not session_is_open():
        return False
    try:
        entries = load_session()
    except Exception:
        return False
    if not session_is_incomplete(entries):
        return False
    remove_file(temp_vault_file_list_path)
    print("ℹ️  Cleared incomplete session (no decrypt backups/sidecars found); retrying open.")
    return True


def _backup_gone_message(paths: list[str]) -> str:
    """How to finish a close whose .vault backups are gone and whose files still hold plaintext."""
    if len(paths) == 1:
        return (
            f"The .vault backup of {rel_path(paths[0])} is gone, so close cannot re-encrypt "
            f"it as it was. {_BACKUP_GONE_FIX.format(it='it')}"
        )
    shown = ", ".join(rel_path(path) for path in paths[:5])
    more = f" and {len(paths) - 5} more" if len(paths) > 5 else ""
    return (
        f"The .vault backups of {shown}{more} are gone, so close cannot re-encrypt "
        f"them as they were. {_BACKUP_GONE_FIX.format(it='them')}"
    )


def _require_close_password(entries, vault: SourceVault) -> None:
    """Refuse close unless these secrets decrypt every .vault backup from the open.

    close re-encrypts each edited value with the secret that decrypts its
    backup (encrypt_like), so a backup no loaded secret decrypts cannot be
    closed, and a different password must not silently re-key anything. Every
    backup is checked before any file is written: with several vault ids, one
    backup proves only its own secret. pilfer < 2.31 also stored an unsalted
    SHA-256 of the password in vaultedFileList.json, which is far cheaper to
    guess offline than the vault's own key derivation.
    """
    checked = 0
    labels: set[str] = set()
    for entry in entries:
        backup = encrypted_backup_path(entry["path"])
        if not os.path.isfile(backup):
            continue
        data = read_no_follow(backup, "backup")
        if entry.get("kind") == "inline":
            ciphertexts = [span.ciphertext for span in find_inline_vault_spans(data)]
        else:
            ciphertexts = [normalize_whole_file_vault(data)]
        if not all(decrypts(vault, ciphertext) for ciphertext in ciphertexts):
            raise PilferError(
                "Vault password does not match the password used for 'pilfer open' "
                f"(it does not decrypt the backup of {rel_path(entry['path'])}). Refusing to close "
                "(would re-key modified files under a different password). Use the same "
                "-p / --vault-id / ansible.cfg password as open."
            )
        labels.update(label for label in map(vault_label, ciphertexts) if label)
        checked += 1
    if checked:
        # Another source (ansible.cfg's password, say) decrypted the backups.
        # A flag that decrypts none of them may be a new password meant as a
        # rotation; close never changes passwords, so refuse. Only a flag that
        # could be that: an unlabelled one, or one whose label a backup carries.
        # `--vault-id dev@X --vault-id prod@X` on a session that holds only dev
        # files opened fine, and its prod flag is merely unused.
        for source in vault.unused_explicit():
            if source.vault_id == C.DEFAULT_VAULT_IDENTITY or source.vault_id in labels:
                if source.secret is None:
                    raise PilferError(
                        f"Vault password from {source.flag} could not be loaded (Ansible "
                        "printed why above). Refusing to close; fix or drop the flag."
                    )
                raise PilferError(
                    f"Vault password from {source.flag} does not match the password used for "
                    "'pilfer open': it decrypts none of the session's backups, which another "
                    "source (ansible.cfg, vault_identity_list or another flag) does. Refusing "
                    "to close. close keeps each file's password; use 'pilfer rekey' to change "
                    "it, or drop the flag if it is not meant to decrypt anything in this session."
                )
        warn_unused_sources(vault, "the session's files")
        return
    raise PilferError(_backup_gone_message([entry["path"] for entry in entries]))


def open_vault_files(
    vault_password_file_path=None,
    *,
    include_encrypted_vars: bool = False,
    announce_skips: bool = True,
) -> int:
    """pilfer open: find vault targets, record the session, decrypt them.

    Only whole-file vaults unless include_encrypted_vars, which also opens
    inline !vault values. Close re-encrypts whatever the
    session recorded, so it needs no such flag. Returns how many files opened.
    """
    prepare_project()
    if session_is_open() and not _abandon_incomplete_session():
        raise PilferError(
            f"Session already open ({temp_vault_file_list_path} exists). "
            "Run 'pilfer close' first. Re-running open would destroy "
            "encrypted backups and can leave secrets in plaintext.",
            code="session_open",
        )

    # Single walk: orphan detection + discovery (nested skips once).
    scan = scan_project(
        include_encrypted_vars=include_encrypted_vars, announce_skips=announce_skips
    )
    assert_no_orphaned_open_state(scan)
    unread_all = sorted(scan.unreadable + scan.unreadable_other)
    # It may be a vault; it stays as it is, so the user must know.
    for line in capped(
        [
            f"Could not read {safe_text(rel_path(path))} ({safe_text(reason)}); it was not opened."
            for path, reason in unread_all
        ],
        FIX_AND_RERUN,
    ):
        print(f"⚠️  {line}", file=sys.stderr)
    found = scan.targets
    if not found:
        unread = len(scan.unreadable) + len(scan.unreadable_other)
        if unread:
            # An error, not "No vault files found": the vault may be among them.
            raise PilferError(
                f"No readable vault files found ({unread} could not be read, see above)"
            )
        if include_encrypted_vars and scan.skipped_vault_values:
            # Unsupported !vault forms only: say so rather than hide them.
            print(
                f"⚠️  {describe_skipped_vault_values(scan)}. They stay encrypted.",
                file=sys.stderr,
            )
        print("No vault files found in current directory tree.")
        return 0

    # Load the secrets now, once, so a missing password fails before anything
    # is written and a password script or prompt runs only one time.
    vault = load_vault(vault_password_file_path)
    write_session(found)

    whole = sum(1 for e in found if e["kind"] == "file")
    print(
        f"ℹ️  Found {len(found)} vault target(s) "
        f"({whole} whole-file, {len(found) - whole} with inline values)"
    )
    if not include_encrypted_vars:
        print("(inline !vault values skipped - pass --include-encrypted-vars to open them)")
    elif scan.skipped_vault_values:
        print(
            f"⚠️  {describe_skipped_vault_values(scan)}. They stay encrypted.",
            file=sys.stderr,
        )
    try:
        opened = decrypt_vault_files(vault=vault)
        warn_unused_sources(vault, "the opened files")
        return opened
    except NothingOpened:
        # This open wrote the session list a moment ago, under the caller's
        # project lock, and every file cleaned up after itself.
        remove_file(temp_vault_file_list_path)
        prune_empty_dirs(temp_hidden_encrypted_copies_directory_path)
        raise


def _publish_opened(
    vaulted_file_path: str, kind: str, plaintext: bytes, original: bytes, backups: dict
) -> None:
    """Write the .vault backups and the sidecar, then the plaintext. Undo all of it on failure.

    The sidecar goes before the plaintext, so a crash never leaves unmarked
    plaintext. The plaintext replace is atomic: until it lands the file still
    holds its ciphertext, so cleanup removes only what this call wrote and
    never rewrites the target. expected=original: if the file changed while it
    was decrypted (an editor, or a tool other than pilfer), publishing this
    plaintext would throw that change away.

    An interrupt can land after write_atomic's os.replace (in its directory
    fsync). The target then holds the plaintext, and the backups and sidecar
    are the only record of how to close it: they stay, and close restores it.
    """
    written = []
    try:
        ensure_private_dir(backup_dir_for(vaulted_file_path))
        # Recorded before each write: an interrupt in write_atomic's directory
        # fsync lands after the replace, and a file not recorded would be left
        # for close or open to trip over. Cleanup tolerates one never written.
        for path, data in backups.items():
            written.append(path)
            write_atomic(path, data)
        written.append(open_sidecar_path(vaulted_file_path))
        write_open_sidecar(vaulted_file_path, kind)
        write_atomic(vaulted_file_path, plaintext, expected=original, action="open")
    except BaseException:
        if not still_holds(vaulted_file_path, plaintext, "vault file"):
            for path in written:
                remove_file(path)
        raise


@locked_by_path
def _decrypt_whole_file(vaulted_file_path: str, vault: VaultLib, cwd: Path) -> None:
    """Open one whole-file vault."""
    validate_target_path(vaulted_file_path, cwd)

    with open(vaulted_file_path, "rb") as f:
        raw = f.read()

    # Tolerate BOM / leading whitespace on whole-file vaults (editors).
    encrypted_data = normalize_whole_file_vault(raw)

    if not is_whole_file_vault(encrypted_data):
        raise PilferError(
            "Input is not vault encrypted data (refusing to overwrite encrypted backup)"
        )

    decrypted_bytes = vault.decrypt(encrypted_data)

    _publish_opened(
        vaulted_file_path,
        "file",
        decrypted_bytes,
        raw,
        {
            # The raw bytes, BOM and leading whitespace included, so an
            # unchanged close puts back exactly what was there.
            encrypted_backup_path(vaulted_file_path): raw,
            hash_backup_path(vaulted_file_path): sha256_hex(decrypted_bytes).encode("utf-8"),
        },
    )


@locked_by_path
def _decrypt_inline_file(vaulted_file_path: str, vault: VaultLib, cwd: Path) -> int:
    """Decrypt inline values. Returns how many."""
    validate_target_path(vaulted_file_path, cwd)

    with open(vaulted_file_path, "rb") as f:
        original = f.read()

    new_content, records = decrypt_inline_content(original, vault)
    if not records:
        raise PilferError(f"No inline !vault values found in {rel_path(vaulted_file_path)}")

    _publish_opened(
        vaulted_file_path,
        "inline",
        new_content,
        original,
        {
            # Full original, for the unchanged-file shortcut on close.
            encrypted_backup_path(vaulted_file_path): original,
            hash_backup_path(vaulted_file_path): sha256_hex(new_content).encode("utf-8"),
            inline_meta_path(vaulted_file_path): json.dumps(
                {"format": INLINE_FORMAT, "spans": records}, indent=2
            ).encode("utf-8"),
        },
    )

    return len(records)


def decrypt_vault_files(vault_password_file_path=None, *, vault: VaultLib | None = None):
    """Decrypt all vault entries listed in the current session.

    vault_password_file_path is a path or VaultSources; a vault already loaded
    (by open) is used as it is.
    Returns the number of successfully decrypted entries.
    Raises PilferError if any entry fails (session list retained for recovery).
    """
    entries = load_session()
    if vault is None:
        vault = load_vault(vault_password_file_path)
    cwd = Path.cwd().resolve()

    ensure_private_dir(temp_hidden_encrypted_copies_directory_path)

    # Record each file's mode and group before any is opened, which makes it
    # 0600 with the opener's group. Close puts them back, and after an
    # interrupted open the session must already hold them.
    for entry in entries:
        try:
            entry.update(vault_mode_and_group(entry["path"]))
        except OSError:
            pass  # the decrypt below reports a file that is not there
    write_session(entries)

    failed = []
    succeeded = []

    for entry in entries:
        path = entry["path"]
        kind = entry.get("kind", "file")
        try:
            if kind == "inline":
                _decrypt_inline_file(path, vault, cwd)
            else:
                _decrypt_whole_file(path, vault, cwd)
            succeeded.append(entry)
        except Exception as e:
            print(
                f"Failed to decrypt {safe_text(rel_path(path))}: {safe_multiline(str(e))}",
                file=sys.stderr,
            )
            failed.append(path)

    if failed and not succeeded:
        # Each file undid what it wrote, and nothing else is touched here: the
        # session list and .vault may belong to an open that is still in use.
        # The CLI, which wrote this session list under the project lock, clears it.
        raise NothingOpened(
            f"Failed to decrypt all {len(entries)} file(s); nothing was opened. "
            "Fix the errors and retry 'pilfer open'."
        )

    write_session(succeeded)

    if failed:
        raise PilferError(
            f"Failed to decrypt {len(failed)} of {len(entries)} file(s); "
            f"{len(succeeded)} file(s) are open. To open the rest: run 'pilfer close', "
            "fix the errors above, then run 'pilfer open' again."
        )

    return len(succeeded)


def require_round_trip(vault: VaultLib, ciphertext: bytes, plaintext: bytes, path: str) -> None:
    """Refuse to publish ciphertext unless it decrypts to exactly plaintext.

    Not merely that it decrypts: a wrong secret under the right password is
    still a lost secret. Ansible raises several types for a bad blob.
    """
    try:
        ok = vault.decrypt(normalize_whole_file_vault(ciphertext)) == plaintext
    except Exception:
        ok = False
    if not ok:
        raise PilferError(
            f"Refusing to replace {rel_path(path)}: new ciphertext does not decrypt to the edit"
        )


@locked_by_path
def _recrypt_whole_file(
    vaulted_file_path: str, vault: VaultLib, cwd: Path, restore: dict | None = None
) -> bool:
    """Re-encrypt a whole-file vault. Returns True if modified.

    Does not delete session backups - caller cleans up only after all entries succeed
    so a partial close remains retryable. Idempotent if the working file is already
    vault ciphertext from a prior interrupted close.
    """
    validate_target_path(vaulted_file_path, cwd)

    encrypted_backup = encrypted_backup_path(vaulted_file_path)
    hash_path = hash_backup_path(vaulted_file_path)

    # read_no_follow: a FIFO or link planted as the backup, hash or target must
    # fail the close, not block it.
    old_encrypted_data = read_no_follow(encrypted_backup, "backup")
    new_data_bytes = read_no_follow(vaulted_file_path, "vault file")
    # The target still is the backup ciphertext: an interrupted close already
    # wrote it back, or an open was killed after writing the backup and before
    # the hash. Checked before the hash is read, because that open left none.
    if is_whole_file_vault(new_data_bytes) and normalize_whole_file_vault(
        new_data_bytes
    ) == normalize_whole_file_vault(old_encrypted_data):
        return False
    old_hash = read_no_follow(hash_path, "hash backup").decode("utf-8", "replace").strip()

    if old_hash != sha256_hex(new_data_bytes):
        if is_whole_file_vault(new_data_bytes):
            normalized = normalize_whole_file_vault(new_data_bytes)
            if not decrypts(vault, normalized):
                raise PilferError(
                    "File is already vault-encrypted but not with the session password; "
                    "refusing to continue"
                )
            print(
                f"ℹ️  Already re-encrypted (retrying close): {safe_text(rel_path(vaulted_file_path))}"
            )
            # Open left the file 0600; put back the recorded mode and group.
            publish_vault(
                vaulted_file_path,
                new_data_bytes,
                expected=new_data_bytes,
                action="close",
                restore=restore or {},
            )
            return True
        # Same rule as an emptied inline value (recrypt_inline_content): a
        # truncating redirect or an editor crash is far more likely than a new
        # secret that is empty. A vault that was empty at open never gets here:
        # its hash matches.
        if not new_data_bytes:
            raise PilferError(
                f"{rel_path(vaulted_file_path)} is empty. Put its content back, or delete "
                "the file and run 'pilfer close --confirm-delete'."
            )
        # The secret that decrypts the backup, under its vault-id label (a 1.2
        # header stays 1.2), as ansible-vault edit does.
        new_encrypted_data = encrypt_like(
            vault, new_data_bytes, normalize_whole_file_vault(old_encrypted_data)
        )
        print(f"ℹ️  Re-encrypting modified file: {safe_text(rel_path(vaulted_file_path))}")
        modified = True
    else:
        new_encrypted_data = old_encrypted_data
        modified = False

    # Prove the bytes round-trip before replace. open('wb') would truncate the
    # live file first; a crash or short write then left garbage that a retry
    # re-encrypted, and the .vault backup was deleted on the way out. An
    # unchanged file gets its backup back, which decrypts to the same bytes:
    # the hashes matched.
    require_round_trip(vault, new_encrypted_data, new_data_bytes, vaulted_file_path)
    publish_vault(
        vaulted_file_path,
        new_encrypted_data,
        expected=new_data_bytes,
        action="close",
        restore=restore or {},
    )

    return modified


@locked_by_path
def _recrypt_inline_file(
    vaulted_file_path: str,
    vault: VaultLib,
    cwd: Path,
    confirm_delete: bool = False,
    restore: dict | None = None,
) -> bool:
    """Re-encrypt inline values. Returns True if any was modified/removed.

    Idempotent if a prior close already restored/re-encrypted the file (no markers).
    """
    validate_target_path(vaulted_file_path, cwd)

    backup = read_no_follow(encrypted_backup_path(vaulted_file_path), "backup")
    current = read_no_follow(vaulted_file_path, "vault file")
    # The working copy still is the backup ciphertext: an interrupted close
    # already wrote it back, or an open was killed after writing the backup and
    # before the hash. Checked before the hash is read, because that open left none.
    if current == backup:
        return False
    old_hash = (
        read_no_follow(hash_backup_path(vaulted_file_path), "hash backup")
        .decode("utf-8", "replace")
        .strip()
    )

    if old_hash == sha256_hex(current):
        publish_vault(
            vaulted_file_path, backup, expected=current, action="close", restore=restore or {}
        )
        return False

    meta = json.loads(read_no_follow(inline_meta_path(vaulted_file_path), "inline metadata"))
    if meta.get("format") != INLINE_FORMAT:
        raise PilferError(
            f"{rel_path(vaulted_file_path)} was opened by an older pilfer, which showed some secrets "
            "in a form this release reads differently. Close it with the pilfer release "
            "that opened it, or restore the file from its .vault backup."
        )
    spans = meta.get("spans", [])

    # Interrupted close after successful recrypt: no markers left. Only treat as
    # done when none of the opened secrets still appear as plaintext and any
    # remaining keys hold decryptable !vault ciphertext (not garbage tags).
    if MARKER_RE.search(current) is None:
        if not spans:
            raise PilferError(
                "Inline session metadata has no values; refusing to treat file as "
                "already re-encrypted (would clear session while plaintext may remain)."
            )
        unsafe = unsafe_missing_marker_names(current, spans, vault, baseline=backup)
        if unsafe:
            raise MarkerMissingSecretPresent(unsafe[0], _span_id_for(unsafe[0], spans) or 0)
        removed_like = intentional_removal_candidate_names(current, spans)
        if removed_like and not confirm_delete:
            span_id = _span_id_for(removed_like[0], spans)
            if span_id is not None:
                raise SecretLineDeleted(removed_like[0], span_id)
        print(
            f"⏭️  Already re-encrypted inline file (retrying close): "
            f"{safe_text(rel_path(vaulted_file_path))}"
        )
        # Open left the file 0600; put back the recorded mode and group.
        publish_vault(
            vaulted_file_path, current, expected=current, action="close", restore=restore or {}
        )
        return True

    # recrypt_inline_content refuses (ValueError) unless its output reads back
    # as the edited file with every opened value decrypting to its edit.
    result = recrypt_inline_content(
        current, spans, vault, confirm_delete=confirm_delete, baseline=backup
    )
    publish_vault(
        vaulted_file_path, result.content, expected=current, action="close", restore=restore or {}
    )

    if result.removed_vars:
        print(f"🔍 Detected removal of {len(result.removed_vars)} inline value(s):")
        for name in result.removed_vars:
            print(f"  - {safe_text(name)}")

    if result.modified_count > len(result.removed_vars):
        changed = result.modified_count - len(result.removed_vars)
        print(
            f"ℹ️  Re-encrypting modified inline value(s) in: {safe_text(rel_path(vaulted_file_path))}"
            f" ({changed} changed)"
        )

    for name, yaml_type in result.typed_notes:
        # Never the value: it is a secret.
        print(
            f"ℹ️  {safe_text(name)}: stored as a string, though plain YAML would read it as {yaml_type}. "
            "An inline !vault value is always a string; convert it where it is used "
            "(for example | int or | bool)."
        )

    return result.modified_count > 0


def _cleanup_entry_backups(vaulted_file_path: str) -> list[str]:
    """Delete what open wrote for one file. Returns the paths that could not be removed."""
    left = [
        path
        for path in (
            encrypted_backup_path(vaulted_file_path),
            hash_backup_path(vaulted_file_path),
            inline_meta_path(vaulted_file_path),
            open_sidecar_path(vaulted_file_path),
        )
        if not remove_file(path)
    ]
    try:
        os.removedirs(backup_dir_for(vaulted_file_path))
    except OSError:
        pass  # not empty: close reports what is left in .vault
    return left


def _drop_nothing_to_close(entries):
    """Leave out entries that have nothing left to close.

    open lists every target before decrypting any. After ctrl-c, the ones it
    had not reached have no backup, sidecar or metadata and are still
    ciphertext: there is nothing to close, and failing on them would leave the
    session open for no reason.

    The same goes for a file whose .vault backup is gone but which is
    ciphertext again (encrypted by hand, or restored from git): close could
    only refuse it for ever. Its leftover sidecar and metadata go with it.
    """
    kept = []
    for entry in entries:
        path = entry["path"]
        if never_opened(entry):
            print(f"ℹ️  Skipping {safe_text(rel_path(path))}: it was never opened.")
            continue
        if backup_lost_but_encrypted(entry):
            print(
                f"ℹ️  {safe_text(rel_path(path))} is encrypted again and its .vault backup "
                "is gone: nothing to close."
            )
            _cleanup_entry_backups(path)
            continue
        kept.append(entry)
    return kept


def _no_session_here_message() -> str:
    """Why close has nothing to do here: a session open above or below, or none."""
    above = session_dir_above(os.path.dirname(os.getcwd()))
    roots = [above] if above else sessions_below()
    if roots:
        shown = ", ".join(safe_text(rel_dir(root)) for root in roots[:3])
        return f"No session in this directory; one is open in {shown}: run 'pilfer close' there."
    return "No session open. Run 'pilfer open' first."


def recrypt_vault_files(vault_password_file_path=None, confirm_delete: bool = False):
    """Re-encrypt vault entries. Only clears the session if every file succeeds.

    Successfully closed entries are removed from the session immediately so a
    later failure leaves a retryable list of remaining plaintext files only.

    Returns the number of modified files (whole-file or inline with changes).
    Raises PilferError on any failure without deleting remaining session artifacts.
    """
    prepare_project()
    if not session_is_open():
        raise PilferError(_no_session_here_message(), code="no_session")

    entries = _drop_nothing_to_close(load_session())
    # An interrupted open can leave nothing to close: no password to load then.
    if entries:
        vault = load_vault(vault_password_file_path)
        _require_close_password(entries, vault)

    cwd = Path.cwd().resolve()

    modified_count = 0
    failed = []
    remaining = list(entries)
    # Files open wrote that close could not delete (warned as they happen).
    left: list[str] = []

    for entry in entries:
        path = entry["path"]
        kind = entry.get("kind", "file")
        try:
            restore = {k: entry[k] for k in ("mode", "gid") if k in entry}
            # Checked before the kind dispatch: an inline file deleted while open
            # would otherwise fail validate_target_path on every retry.
            if not os.path.lexists(path):
                # Deleted while open: drop it on request, or say how to get out.
                if not confirm_delete:
                    raise PilferError(
                        f"{rel_path(path)} is gone: it was deleted or moved while open. "
                        "If you moved or renamed it, move it back and run 'pilfer close' "
                        "again: the copy at the new name is plaintext, and close does not "
                        "encrypt it. If you deleted it, restore it from git and run "
                        "'pilfer close' again, or run 'pilfer close --confirm-delete' to "
                        "drop it from the session."
                    )
                print(
                    f"Dropped {safe_text(rel_path(path))} from the session (the file is "
                    "gone). If it was moved, the file at its new name is still plaintext."
                )
            elif not os.path.isfile(encrypted_backup_path(path)):
                # Some other file still has its backup, so the password check
                # passed; this one cannot be re-encrypted as it was.
                raise PilferError(_backup_gone_message([path]))
            elif kind == "inline":
                if _recrypt_inline_file(
                    path, vault, cwd, confirm_delete=confirm_delete, restore=restore
                ):
                    modified_count += 1
            elif _recrypt_whole_file(path, vault, cwd, restore):
                modified_count += 1
            # Persist session removal before deleting backups so a crash mid-close
            # leaves a retryable list (already-closed files are not re-listed).
            # The save is deliberately per file, not batched: a batched save would
            # list already-closed files whose backups are already deleted, or leave
            # stale backups that block the next open. Cost: two fsyncs per file.
            remaining = [e for e in remaining if e["path"] != path]
            write_session(remaining)
            left += _cleanup_entry_backups(path)
        except InlineCloseRefusal as exc:
            _emit_inline_close_refusal(path, exc)
            failed.append(path)
            write_session(remaining)
        except Exception as e:
            _emit_warning_block(f"Failed to process {rel_path(path)}:", str(e))
            failed.append(path)
            write_session(remaining)
            # Continue attempting other files; all failures reported at end.

    if failed:
        raise PilferError(
            f"Failed to re-encrypt {len(failed)} file(s); session NOT cleared. "
            "Plaintext may remain for failed paths - fix and re-run 'pilfer close'."
        )

    prune_empty_dirs(temp_hidden_encrypted_copies_directory_path)
    if os.path.isdir(temp_hidden_encrypted_copies_directory_path):
        print(
            f"⚠️  Left {temp_hidden_encrypted_copies_directory_path}/ in place: it holds files "
            "this session did not create. Check them before deleting.",
            file=sys.stderr,
        )

    if not remove_file(temp_vault_file_list_path):
        left.append(temp_vault_file_list_path)
    if left:
        # Every file is encrypted, but a sidecar or session list left behind makes
        # status report plaintext and open refuse, and a .vault hash or inline
        # metadata file holds a hash of each secret. Exit 0 would hide that.
        raise PilferError(
            f"Vault files re-encrypted, but {len(left)} file(s) pilfer wrote could not be "
            "removed (see the warnings above). They hold no plaintext, but .vault files hold "
            "hashes of the secrets, and until they are gone 'pilfer status' reports plaintext "
            "and 'pilfer open' refuses. Fix the permissions and delete them, then run "
            "'pilfer status'.",
            files=[rel_path(path) for path in left],
        )
    return modified_count
