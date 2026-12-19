# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Shared publish helpers for open, close, rekey, and set.

Every file pilfer writes goes through write_atomic: a same-directory temp,
flushed to the disk (flush_to_disk), an optional compare against the bytes the
edit was based on, then os.replace and a directory flush. A crash leaves either
the old file or the new one, never a truncated one.

os.replace swaps in a new inode, so a lock on the vault file does not cover
the file another pilfer process is about to publish. The lock lives on a
sibling that os.replace never swaps; it is removed when the lock is released
(a killed pilfer leaves one behind, and the next run reuses it).
"""

import errno
import fcntl
import functools
import os
import stat
import sys
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path

from pilfer.errors import PilferError, rel_path, safe_text

# Empty sibling of the vault. Scan skips it. Not the temp prefix:
# open deletes extensionless .pilfer-rekey-* leftovers, which would drop a
# lock another process is waiting on.
LOCK_SUFFIX = ".pilfer-lock"
# Prefix of every write_atomic temp. The name predates set and close using it;
# scan and stale-temp cleanup match it, and leftovers from older releases have it.
TEMP_PREFIX = ".pilfer-rekey-"
# Session files, backups, sidecars, and opened plaintext.
PRIVATE_MODE = 0o600
# macOS only. Python defines F_FULLFSYNC nowhere else, and Linux fsync already
# waits for the drive.
_FULLFSYNC: int | None = getattr(fcntl, "F_FULLFSYNC", None) if sys.platform == "darwin" else None


def flush_to_disk(fd: int) -> None:
    """Flush fd's file or directory to the disk itself, so a power cut cannot lose it.

    On macOS fsync(2) only hands the data to the drive, which may keep it in
    its write cache; F_FULLFSYNC makes the drive write it out. Without it a
    power cut on a Mac with no battery can undo a rename that later steps
    relied on (see _fsync_directory). Cost, measured on APFS on an internal
    Apple SSD: about 4 ms a call against 0.03 ms for fsync, and write_atomic
    makes two calls, so opening 100 vaults takes a few seconds longer.

    A filesystem that does not support it (SMB, exFAT) refuses with an OSError;
    plain fsync is then the best there is. A real I/O error fails both, and the
    one from fsync is raised.
    """
    if _FULLFSYNC is not None:
        try:
            fcntl.fcntl(fd, _FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def write_atomic(
    path: str | os.PathLike,
    data: bytes,
    *,
    mode: int = PRIVATE_MODE,
    gid: int | None = None,
    expected: bytes | None = None,
    publish: bool = True,
    action: str = "the edit",
) -> None:
    """Replace path with data, or leave it exactly as it was.

    mode and gid are set on the temp before any data is written, so the bytes
    never sit in a file with looser permissions. A vault keeps its own mode and
    group (pass them from os.stat); everything else is private.

    expected: the bytes this edit was based on. If the file no longer holds
    them, nothing is written. That catches an editor or another tool saving in
    between; pilfer processes also exclude each other with vault_file_lock.

    publish=False runs every step except the rename, then removes the temp:
    set's check_only uses it to report a read-only directory or a full disk
    before the caller does something it cannot undo. A mode or os.access check
    would miss ACLs, read-only mounts and sandbox denials. Not covered: a
    sticky directory where the vault belongs to another user, which refuses
    only the rename itself.
    """
    path = os.fspath(path)
    if os.path.islink(path):
        # open('wb') would follow the link; os.replace would swap the link
        # itself. Both write somewhere other than the file pilfer means.
        raise PilferError(
            f"Refusing to operate on symlink (write would follow it): {rel_path(path)}"
        )
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=TEMP_PREFIX, dir=directory)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as handle:
            try:
                os.fchmod(handle.fileno(), mode)
            except OSError:
                pass  # mkstemp already made it 0600, the tighter choice
            if gid is not None and gid != os.fstat(handle.fileno()).st_gid:
                try:
                    os.fchown(handle.fileno(), -1, gid)
                except OSError:
                    # Only a member of the group (or root) can set it. The file
                    # holds ciphertext, so the editor's group is an acceptable
                    # fallback; refusing would block the edit for no safety gain.
                    pass
            handle.write(data)
            handle.flush()
            flush_to_disk(handle.fileno())
        if expected is not None and (os.path.islink(path) or Path(path).read_bytes() != expected):
            raise PilferError(f"{rel_path(path)} changed during {action}; nothing written. Retry")
        if publish:
            os.replace(tmp, path)
            replaced = True
            _fsync_directory(directory)
    finally:
        # BaseException too: KeyboardInterrupt must not leave the temp behind,
        # and for open the temp holds plaintext.
        if not replaced:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def vault_mode_and_group(path: str | os.PathLike) -> dict:
    """The mode and group a vault should keep when pilfer rewrites it."""
    st = os.stat(path)
    return {"mode": stat.S_IMODE(st.st_mode), "gid": st.st_gid}


def publish_vault(
    path: str | os.PathLike,
    ciphertext: bytes,
    *,
    expected: bytes,
    action: str,
    restore: dict | None = None,
    publish: bool = True,
) -> None:
    """Write ciphertext to a vault path, keeping the vault's mode and group.

    restore: the mode and group to put back. close passes the ones recorded at
    open, because open replaced the file with 0600 plaintext. rekey and set
    leave it out and the file's own are read. Sessions opened by pilfer < 2.31
    recorded neither; those files stay 0600.
    """
    restore = restore if restore is not None else vault_mode_and_group(path)
    write_atomic(
        path,
        ciphertext,
        mode=restore.get("mode", PRIVATE_MODE),
        gid=restore.get("gid"),
        expected=expected,
        publish=publish,
        action=action,
    )


def _fsync_directory(directory: str) -> None:
    """Make the rename durable.

    Without it a power cut can undo the rename after later steps (deleting the
    .vault backup and the sidecar on close) have landed, which would bring
    plaintext back with nothing marking it.
    """
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        flush_to_disk(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _open_lock_file(lock_path: Path) -> int:
    """Open (creating) the lock file as a private regular file, refusing symlinks."""
    # O_NOFOLLOW: a planted sibling symlink must not be chmod'd or created through.
    # os.open fds are non-inheritable (PEP 446), so no O_CLOEXEC is needed.
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(exc.errno, f"refusing symlink lock file {lock_path}") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            # A FIFO or device opened here is not ours to chmod.
            raise OSError(errno.EINVAL, f"pilfer lock is not a regular file: {lock_path}")
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _names_inode(lock_path: Path, fd: int) -> bool:
    """True if lock_path still names the file that fd has open."""
    try:
        on_disk = os.stat(lock_path, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return os.path.samestat(on_disk, os.fstat(fd))


@contextmanager
def vault_file_lock(path: str | os.PathLike) -> Generator[None, None, None]:
    """Block other pilfer publishes of this path until the with-block ends.

    flock is on a sibling, held from the first read through os.replace. The
    sibling is removed on the way out; only a killed pilfer leaves one, and the
    next run reuses it and removes it.

    Removing a flock file needs two steps, or two holders can coexist:
    - The holder unlinks while it still holds the lock. If it unlocked first,
      a third process could create a fresh file and lock it while a waiter
      wakes on the old, unlinked inode and locks that too.
    - A waiter that opened the file before the unlink wakes holding a lock on
      an inode the path no longer names. After flock returns it checks that the
      path still names its inode, and starts over if not.

    Every pilfer that takes this lock must follow this protocol. pilfer 2.x has
    no inode re-check and no unlink, so running it in the same tree as 3.x at
    the same time can leave one of them holding a lock on a dead inode.
    """
    path = Path(path)
    lock_path = path.parent / f"{path.name}{LOCK_SUFFIX}"
    announced = False
    while True:
        fd = _open_lock_file(lock_path)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                # The holder may be waiting on a prompt, a keyring unlock or a
                # slow password script; without this a second run looks hung.
                # Print once, not on each inode-recheck retry.
                if not announced:
                    print(
                        f"Waiting for another pilfer run (lock {safe_text(rel_path(lock_path))})...",
                        file=sys.stderr,
                        flush=True,
                    )
                    announced = True
                fcntl.flock(fd, fcntl.LOCK_EX)
            if _names_inode(lock_path, fd):
                break
        except BaseException:
            os.close(fd)
            raise
        # The previous holder unlinked this inode after we opened it.
        os.close(fd)
    try:
        yield
    finally:
        try:
            # Unlink while still holding the lock (closing the fd is what
            # releases it), and only if the path is still our inode.
            # Best effort: a stale lock in a directory we cannot write opens
            # fine but cannot be unlinked, and that must not replace the
            # block's result or its PilferError. The file stays reusable, and
            # the next run that can write the directory removes it.
            try:
                if _names_inode(lock_path, fd):
                    os.unlink(lock_path)
            except OSError:
                pass
        finally:
            os.close(fd)


def locked_by_path(func: Callable) -> Callable:
    """Run func(path, ...) holding vault_file_lock(path), from its first read to its replace."""

    @functools.wraps(func)
    def wrapper(path, *args, **kwargs):
        with vault_file_lock(path):
            return func(path, *args, **kwargs)

    return wrapper


@contextmanager
def project_session_lock() -> Generator[None, None, None]:
    """One open, close, or rekey at a time in this directory.

    The per-file lock does not cover vaultedFileList.json or .vault. Without
    this, two opens can both pass the session check. The one that finds every
    file already decrypted clears the session list, or rewrites it, and the
    other open's plaintext is left with no session to close it.
    """
    with vault_file_lock(Path.cwd() / ".pilfer-session"):
        yield
