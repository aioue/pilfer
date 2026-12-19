# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""The open session's state on disk, and reads that never follow a link.

vaultedFileList.json lists what open decrypted. .vault/ holds each file's
original bytes, a hash of its plaintext and, for inline files, the span
metadata. A *.pilfer-open sidecar marks each opened file. find-keys, set and
status read this state without opening or closing anything.
"""

import contextlib
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

from pilfer.errors import PilferError, rel_path, safe_text
from pilfer.inline import MARKER_RE, find_inline_vault_spans, is_whole_file_vault
from pilfer.publish import write_atomic

temp_vault_file_list_path = "vaultedFileList.json"
temp_hidden_encrypted_copies_directory_path = ".vault"
# 3: no password fingerprint; close proves the password against a .vault backup.
SESSION_VERSION = 3
# Sibling lock written next to each opened target so orphan detection still works
# if vaultedFileList.json and .vault/ are deleted (whole-file opens have no markers).
OPEN_SIDECAR_SUFFIX = ".pilfer-open"


def session_is_open() -> bool:
    return Path(temp_vault_file_list_path).is_file()


def session_dir_above(directory: str) -> str | None:
    """The nearest directory at or above `directory` that holds a session list, or None."""
    current = os.path.abspath(directory)
    while True:
        candidate = os.path.join(current, temp_vault_file_list_path)
        # lstat, so a planted symlink does not count as a session.
        try:
            if stat.S_ISREG(os.lstat(candidate).st_mode):
                return current
        except OSError:
            pass
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


@contextlib.contextmanager
def in_directory(directory: str):
    """Run with `directory` as the working directory (the session helpers are cwd-relative), then go back."""
    previous = os.getcwd()
    os.chdir(directory)
    try:
        yield
    finally:
        os.chdir(previous)


def backup_dir_for(vaulted_file_path: str) -> str:
    parts = Path(vaulted_file_path).parts
    if parts and parts[0] == os.sep:
        parts = parts[1:]
    return os.path.join(temp_hidden_encrypted_copies_directory_path, *parts)


def encrypted_backup_path(vaulted_file_path: str) -> str:
    return os.path.join(backup_dir_for(vaulted_file_path), "encrypted")


def hash_backup_path(vaulted_file_path: str) -> str:
    return os.path.join(backup_dir_for(vaulted_file_path), "hash")


def inline_meta_path(vaulted_file_path: str) -> str:
    return os.path.join(backup_dir_for(vaulted_file_path), "inline.json")


def open_sidecar_path(vaulted_file_path: str) -> str:
    return f"{vaulted_file_path}{OPEN_SIDECAR_SUFFIX}"


def write_open_sidecar(vaulted_file_path: str, kind: str) -> None:
    """Mark an opened target so orphan scans work without session/.vault."""
    # Atomic replace refuses a pre-planted sidecar symlink instead of truncating
    # whatever it points at.
    write_atomic(
        open_sidecar_path(vaulted_file_path),
        json.dumps({"kind": kind, "path": vaulted_file_path}).encode("utf-8"),
    )


def read_sidecar_kind(vaulted_file_path: str) -> str:
    """ "file" or "inline", as the target's sidecar records it; anything unreadable counts as "file"."""
    try:
        kind = json.loads(read_capped(open_sidecar_path(vaulted_file_path), "sidecar")).get("kind")
    except (PilferError, ValueError, AttributeError):
        return "file"
    return kind if kind in ("file", "inline") else "file"


def remove_file(path: str) -> bool:
    """Delete a file pilfer wrote, if it is there. False when it is still there.

    A failure is printed, not raised: the caller is cleaning up, and whatever
    is left is reported by the orphan check on the next open. Callers whose
    success depends on the removal (close) check the result.
    """
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        print(
            f"Warning: could not remove {safe_text(rel_path(path))}: {exc.strerror}",
            file=sys.stderr,
        )
        return False
    return True


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_target_path(vaulted_file_path: str, cwd: Path) -> Path:
    path = Path(vaulted_file_path)
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        raise PilferError(f"Vault file does not exist: {rel_path(vaulted_file_path)}") from None
    if stat.S_ISLNK(mode):
        raise PilferError(
            f"Refusing to operate on symlink (decrypt would write through it): "
            f"{rel_path(vaulted_file_path)}"
        )

    resolved = path.resolve()
    try:
        resolved.relative_to(cwd)
    except ValueError as exc:
        raise PilferError(
            f"Refusing path outside project directory: {rel_path(vaulted_file_path)}"
        ) from exc
    return resolved


def _refuse_if_symlink(path: str) -> None:
    """Refuse a symlink leaf.

    open() follows the link, so a dangling vaultedFileList.json, .vault, or
    *.pilfer-open planted in the tree truncates or creates the target.
    os.replace does not follow, but the open() writers below would.
    """
    if os.path.islink(path):
        raise PilferError(f"Refusing to operate on symlink (write would follow it): {path}")


def refuse_planted_session_links() -> None:
    _refuse_if_symlink(temp_vault_file_list_path)
    _refuse_if_symlink(temp_hidden_encrypted_copies_directory_path)


def ensure_private_dir(path: str) -> None:
    """Create a real directory. os.makedirs follows a symlink leaf, so a planted
    .vault link would store ciphertext backups outside the project.
    """
    normalized = os.path.normpath(path)
    existing = normalized
    missing = []
    while existing not in ("", ".", os.sep) and not os.path.lexists(existing):
        missing.append(existing)
        parent = os.path.dirname(existing)
        if parent == existing:
            break
        existing = parent
    # dirname("relpath") is "" — that parent is the cwd, which already exists.
    if existing not in ("", ".", os.sep):
        if os.path.islink(existing):
            raise PilferError(
                f"Refusing to use symlink as a directory (writes would follow it): {existing}"
            )
        if os.path.lexists(existing) and not os.path.isdir(existing):
            raise PilferError(f"Refusing to use non-directory path: {existing}")
    for directory in reversed(missing):
        if directory in ("", ".", os.sep):
            continue
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            if os.path.islink(directory) or not os.path.isdir(directory):
                raise PilferError(
                    f"Refusing to use symlink as a directory (writes would follow it): {directory}"
                ) from None
    try:
        os.chmod(normalized, 0o700)
    except OSError:
        pass


_SESSION_LIST_RECOVERY = (
    "To recover, restore the files from the .vault/ backups or fix "
    f"{temp_vault_file_list_path}, then run pilfer close."
)


def _normalize_entries(data):
    """Return session entries from session JSON.

    Lists and {"files": [...]} came from pilfer releases too old to close
    safely here; refuse rather than guess how they opened inline values. A
    password_sha256 field written by pilfer < 2.31 is ignored: close proves
    the password against a .vault backup instead of storing a hash of it.
    """
    # Every entry is read by its "path" later; one without it is damaged, not a KeyError.
    if (
        isinstance(data, dict)
        and isinstance(data.get("entries"), list)
        and all(
            isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"]
            for entry in data["entries"]
        )
    ):
        return data["entries"]
    raise PilferError(
        f"{temp_vault_file_list_path} was written by an older pilfer or is damaged. "
        "Close the session with the pilfer release that opened it. "
        f"{_SESSION_LIST_RECOVERY}"
    )


def load_session():
    try:
        data = json.loads(read_no_follow(temp_vault_file_list_path, "session list"))
    except ValueError:
        raise PilferError(
            f"{temp_vault_file_list_path} is damaged. {_SESSION_LIST_RECOVERY}"
        ) from None
    return _normalize_entries(data)


def _entry_has_open_artifacts(entry) -> bool:
    path = entry["path"]
    return (
        os.path.isfile(encrypted_backup_path(path))
        or os.path.isfile(open_sidecar_path(path))
        or os.path.isfile(inline_meta_path(path))
    )


def _path_still_vault_ciphertext(entry, data: bytes) -> bool:
    """True if path bytes still look like vault ciphertext (open never decrypted)."""
    if entry.get("kind") == "inline":
        return bool(find_inline_vault_spans(data)) or is_whole_file_vault(data)
    return is_whole_file_vault(data)


def session_is_incomplete(entries) -> bool:
    """True when session list exists but decrypt never produced backups/sidecars.

    Only treat as crash-before-decrypt when listed paths still look encrypted.
    If artifacts were deleted after a real open (plaintext remains), do NOT
    abandon - that would let open exit 0 over untracked secrets.
    """
    if not entries:
        return True
    if any(_entry_has_open_artifacts(e) for e in entries):
        return False
    saw_encrypted = False
    for entry in entries:
        data = _read_session_file(entry["path"])
        if data is None:
            continue
        if _path_still_vault_ciphertext(entry, data):
            saw_encrypted = True
        else:
            return False
    return saw_encrypted


def _read_session_file(path: str) -> bytes | None:
    """The bytes of a session entry's file, or None if it is gone or unreadable."""
    try:
        return read_no_follow(path, "session entry")
    except PilferError:
        return None


def write_session(entries) -> None:
    payload = {
        "version": SESSION_VERSION,
        "entries": entries,
    }
    # Temp-and-replace: a crash cannot leave truncated JSON, and a symlink
    # session path is refused instead of followed.
    write_atomic(
        temp_vault_file_list_path,
        json.dumps(payload, indent=2).encode("utf-8"),
    )


# Largest file pilfer reads whole. A vault bigger than this is not a real one, and
# reading it would let a planted file exhaust memory.
MAX_READ_BYTES = 64 * 1024 * 1024


def too_large_message() -> str:
    return f"too large (over {MAX_READ_BYTES // 2**20} MiB)"


def prune_empty_dirs(root: str) -> None:
    """Remove empty directories under root, then root if it is empty. Never removes a file.

    Used instead of rmtree on .vault: anything still in there is a backup or
    session file pilfer did not expect, possibly the only ciphertext of a
    file, and the next open reports it as orphaned state.
    """
    if os.path.islink(root) or not os.path.isdir(root):
        return
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        try:
            os.rmdir(dirpath)
        except OSError:
            pass  # not empty


def vault_dir_has_artifacts() -> bool:
    """True if .vault holds any file. Empty directories hold no backup."""
    root = Path(temp_hidden_encrypted_copies_directory_path)
    if not root.is_dir():
        return False
    return any(not path.is_dir() or path.is_symlink() for path in root.rglob("*"))


def never_opened(entry) -> bool:
    """True for an entry an interrupted open never reached (see _drop_never_opened)."""
    if _entry_has_open_artifacts(entry):
        return False
    data = _read_session_file(entry["path"])
    if data is None:
        return False
    return _path_still_vault_ciphertext(entry, data)


def backup_lost_but_encrypted(entry) -> bool:
    """True when the .vault backup is gone but the file is vault ciphertext again.

    Someone encrypted it by hand (or restored it from git) after .vault/ was
    lost. Close has nothing left to do for it, and refusing would keep the
    session open for good.
    """
    if os.path.isfile(encrypted_backup_path(entry["path"])):
        return False
    data = _read_session_file(entry["path"])
    if data is None:
        return False
    if is_whole_file_vault(data):
        return True
    # An inline file with a marker still holds an opened value.
    return (
        entry.get("kind") == "inline"
        and bool(find_inline_vault_spans(data))
        and MARKER_RE.search(data) is None
    )


def still_holds(path: str, contents: bytes, what: str) -> bool:
    """True only when path is readable and holds contents. Never follows a symlink.

    Decided by content, not by whether write_atomic returned: ctrl-c in its
    directory fsync arrives after os.replace, so the replace may have landed
    (the new password already live, the backup the only copy of the old one)
    even though the call raised. A read error counts as "no" and keeps the
    backup too.
    """
    try:
        return read_no_follow(path, what) == contents
    except PilferError:
        return False


def read_no_follow(path: str, what: str, limit: int | None = None) -> bytes:
    """Read a file without following a symlink, up to limit bytes."""
    try:
        # O_NONBLOCK: opening a FIFO read-only would otherwise block until a
        # writer appears. It has no effect on a regular file.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise PilferError(f"could not read {what}: {exc.strerror}") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise PilferError(f"could not read {what}: not a regular file")
    with os.fdopen(fd, "rb") as handle:
        return handle.read() if limit is None else handle.read(limit)


def read_capped(path, what: str) -> bytes:
    """Read a file without following a link, refusing over MAX_READ_BYTES (the scan's own cap).

    No-follow: a repo can plant a symlink where pilfer expects a vault file, a
    backup or a sidecar, and a read must not go through it.
    """
    data = read_no_follow(str(path), what, MAX_READ_BYTES + 1)
    if len(data) > MAX_READ_BYTES:
        raise PilferError(f"{what} {too_large_message()}")
    return data
