# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""The project walk: vault targets, orphan markers and sidecars, stale temps."""

import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

import ansible.constants as C

from pilfer import session
from pilfer.errors import PilferError, rel_dir, rel_path, safe_text
from pilfer.inline import (
    MARKER_PREFIX,
    VAULT_HEADER_PREFIX,
    find_inline_vault_spans,
    is_whole_file_vault,
    vault_values_pilfer_skips,
)
from pilfer.publish import LOCK_SUFFIX, TEMP_PREFIX
from pilfer.session import (
    OPEN_SIDECAR_SUFFIX,
    refuse_planted_session_links,
    session_dir_above,
    session_is_open,
    temp_hidden_encrypted_copies_directory_path,
    too_large_message,
    vault_dir_has_artifacts,
)

_SKIP_DIR_NAMES = {
    temp_hidden_encrypted_copies_directory_path,
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    # Ansible's own install and cache directory, the Ansible analogue of .venv:
    # a project-local collections_path or roles_path (./.ansible/collections) and
    # ansible-lint's project cache (.ansible/{collections,modules,roles}) put
    # third-party collections here. Their test fixtures include vaults on other
    # passwords (ansible.windows win_copy), which made every get and update in
    # the project refuse ("may also be in 2 file(s) that could not be read") and
    # open and rekey fail on files nobody edits. Not the project's vaults.
    ".ansible",
}


# Skip binary / non-text artifacts during discovery (extension denylist).
# Unknown or text-like extensions are still scanned so inline !vault in
# unusual filenames is not missed when --include-encrypted-vars is set.
_SKIP_FILE_EXTENSIONS = frozenset(
    {
        ".db",
        ".sqlite",
        ".sqlite3",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tif",
        ".tiff",
        ".gz",
        ".zip",
        ".tar",
        ".tgz",
        ".bz2",
        ".xz",
        ".zst",
        ".zstd",
        ".lz4",
        ".7z",
        ".whl",
        ".egg",
        ".so",
        ".dylib",
        ".dll",
        ".o",
        ".a",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".pdf",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".webm",
        ".mkv",
        ".iso",
        ".img",
        ".dmg",
        ".bin",
        ".exe",
    }
)


def _should_skip_by_extension(file_path: str) -> bool:
    """True for known binary / non-text extensions we never treat as vault YAML.

    Every suffix counts. splitext('backup.tar.zst') is only '.zst', so a last-
    suffix check read those archives in full (hundreds of MB on this homelab).
    """
    return any(suffix.lower() in _SKIP_FILE_EXTENSIONS for suffix in Path(file_path).suffixes)


def _is_nested_git_checkout(path: str) -> bool:
    """True if path is its own git checkout (.git directory or submodule gitfile)."""
    git_meta = os.path.join(path, ".git")
    return os.path.isdir(git_meta) or os.path.isfile(git_meta)


def classify_file_bytes(file_path: str, data: bytes, include_encrypted_vars: bool = False):
    """Classify from already-read bytes (avoids a second open during scan)."""
    if file_path.endswith(OPEN_SIDECAR_SUFFIX):
        return None
    if not data:
        return None
    # The whole buffer, not a prefix: a slice would let >256 bytes of leading
    # whitespace hide the vault header from this check.
    if is_whole_file_vault(data):
        return "file"
    if not include_encrypted_vars:
        return None
    if VAULT_HEADER_PREFIX in data and find_inline_vault_spans(data):
        return "inline"
    return None


@dataclass
class ProjectScan:
    """Result of a single project walk (targets + orphan signals)."""

    targets: list = field(default_factory=list)
    marker_files: list = field(default_factory=list)
    sidecar_files: list = field(default_factory=list)
    nested_skipped: list = field(default_factory=list)
    # (path, count) of !vault values Ansible reads that pilfer does not open.
    # Only collected with include_encrypted_vars.
    skipped_vault_values: list = field(default_factory=list)
    # (path, strerror) of files that could not be opened. A vault file that is
    # unreadable must not vanish from the result, so find-keys reports these.
    unreadable: list = field(default_factory=list)
    # Same, for files that cannot be a vault by extension: warned about, not failures.
    unreadable_other: list = field(default_factory=list)
    # Paths of files with `key: !vault |` blocks whose name is not an Ansible YAML
    # name, so pilfer does not read them. Only collected with include_encrypted_vars.
    inline_other_names: list = field(default_factory=list)


def _could_hold_vault(name: str) -> bool:
    """Whether a file of this name can be a vault target, by name alone.

    Whole-file vault detection ignores names, but inline `!vault` values are read
    only from files that pass this test (a README quoting an encrypt_string
    example is not a target). Ansible's YAML extensions (.yml, .yaml, .json by
    default) and extensionless files. A dotfile with no extension (.env) does not count, but one with a
    YAML extension (.vault.yml) does. marker_files keeps its own, wider test: a
    marker in any dotfile or extensionless file is orphan evidence, and missing
    one would fail open.
    """
    extension = os.path.splitext(name)[1].lower()
    if not extension:
        return not name.startswith(".")
    return extension in C.YAML_FILENAME_EXTENSIONS


def is_regular_file(path: str) -> bool:
    """True for a regular file, not a symlink, FIFO or device. lstat, so nothing is opened."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def scan_project(include_encrypted_vars: bool = False, announce_skips: bool = True) -> ProjectScan:
    """Walk the tree once: vault targets, orphan markers/sidecars, nested skips."""
    marker = MARKER_PREFIX.encode("utf-8")
    result = ProjectScan()
    walk_dir = os.path.abspath(os.getcwd())

    def note_unreadable_dir(exc: OSError) -> None:
        # os.walk skips a directory it cannot list. A vault could be inside, so
        # find-keys must not report a clean result for the tree.
        result.unreadable.append((exc.filename or walk_dir, exc.strerror or "unreadable"))

    def note_unreadable(name: str, file_path: str, denylisted: bool, reason: str) -> None:
        # Only a file that could hold a vault counts. A bad .pem, .txt or
        # dotfile is a warning, not a failure.
        if denylisted:
            return
        if _could_hold_vault(name):
            result.unreadable.append((file_path, reason))
        else:
            result.unreadable_other.append((file_path, reason))

    for dirpath, dirnames, filenames in os.walk(walk_dir, onerror=note_unreadable_dir):
        kept = []
        for d in dirnames:
            if d in _SKIP_DIR_NAMES:
                continue
            child = os.path.join(dirpath, d)
            if _is_nested_git_checkout(child):
                result.nested_skipped.append(child)
                if announce_skips:
                    print(
                        f"⏭️  Skipping nested git repo: {safe_text(rel_path(child))}"
                        f" (run 'pilfer open' from that directory instead)"
                    )
                continue
            kept.append(d)
        dirnames[:] = kept

        for name in filenames:
            file_path = os.path.join(dirpath, name)
            # lstat, not islink: open() on a FIFO or device blocks the walk, and
            # a symlink is never a target.
            if not is_regular_file(file_path):
                continue
            # Sibling used by vault_file_lock (it can exist while another pilfer
            # runs, or after a killed one). Not a vault target.
            if name.endswith(LOCK_SUFFIX):
                continue
            # Sidecars / markers must be collected even if renamed behind the
            # rekey temp prefix or a denylisted extension - otherwise orphan
            # detection fail-opens.
            if file_path.endswith(OPEN_SIDECAR_SUFFIX):
                result.sidecar_files.append(file_path)
                continue
            denylisted = _should_skip_by_extension(file_path)
            # Markers count in YAML and extensionless Ansible files (group_vars/all)
            # and in denylisted renames (.pyc, .db), which must still block open.
            # Docs and scripts that quote the prefix are not orphan evidence.
            marker_capable = denylisted or os.path.splitext(name)[1].lower() in (
                ".yml",
                ".yaml",
                "",
            )
            try:
                with open(file_path, "rb") as open_file:
                    # Cap denylisted reads: markers are small ASCII; avoid
                    # slurping multi-GB binaries during orphan detection.
                    data = open_file.read(1_048_576 if denylisted else session.MAX_READ_BYTES + 1)
            except OSError as exc:
                note_unreadable(name, file_path, denylisted, exc.strerror or "unreadable")
                continue
            if not data:
                continue
            marker_found = marker_capable and marker in data
            if marker_found:
                result.marker_files.append(file_path)
            if len(data) > session.MAX_READ_BYTES and not denylisted:
                # Never classified as a target. One with no vault header and no
                # marker in the part read (a 70 MB log or .csv) cannot hold a
                # vault: skip it silently, so it does not block rekey or fail
                # find-keys.
                if VAULT_HEADER_PREFIX in data or marker_found:
                    note_unreadable(name, file_path, denylisted, too_large_message())
                continue
            if denylisted:
                # A vault under a binary file name (certs.tar.gz) is never a target,
                # so rekey would skip it and report success with it still on the old
                # password. Warn, so rekey refuses. data is the first 1 MiB only.
                if is_whole_file_vault(data):
                    result.unreadable_other.append(
                        (
                            file_path,
                            "a vault with a binary file name; pilfer does not rekey it "
                            "(use ansible-vault rekey, or move it out of the tree)",
                        )
                    )
                continue
            # Staging leftovers are never vault targets, but may still carry
            # orphan markers above.
            if name.startswith(TEMP_PREFIX):
                continue
            # Inline values count only in Ansible YAML names: a README or doc with
            # an example `key: !vault |` block must not fail get, update or rekey.
            # A whole-file vault is still found under any name. Rekey is told about
            # the other files (inline_other_names) so real values are not missed.
            # An explicitly named file skips this walk and is classified by content.
            inline_capable = include_encrypted_vars and _could_hold_vault(name)
            kind = classify_file_bytes(file_path, data, include_encrypted_vars=inline_capable)
            if (
                include_encrypted_vars
                and not inline_capable
                and kind is None
                and VAULT_HEADER_PREFIX in data
                and find_inline_vault_spans(data)
            ):
                result.inline_other_names.append(file_path)
            inline_scan = inline_capable and kind != "file"
            if kind:
                result.targets.append({"kind": kind, "path": file_path})
            if inline_scan:
                skipped = vault_values_pilfer_skips(data)
                if skipped:
                    result.skipped_vault_values.append((file_path, skipped))
    return result


def open_sidecar_targets() -> list[str]:
    """Absolute paths of the files under the current directory that have a *.pilfer-open sidecar.

    Names only: nothing is read, so status and close can ask it cheaply. It
    skips the same directories as scan_project.
    """
    found = []
    for dirpath, dirnames, filenames in os.walk(os.path.abspath(os.getcwd())):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in _SKIP_DIR_NAMES and not _is_nested_git_checkout(os.path.join(dirpath, d))
        ]
        for name in filenames:
            sidecar = os.path.join(dirpath, name)
            if name.endswith(OPEN_SIDECAR_SUFFIX) and is_regular_file(sidecar):
                found.append(sidecar[: -len(OPEN_SIDECAR_SUFFIX)])
    return sorted(found)


def sessions_below() -> list[str]:
    """Absolute directories of the sessions that hold files under the current directory open."""
    return sorted(
        {
            root
            for target in open_sidecar_targets()
            if (root := session_dir_above(os.path.dirname(target)))
        }
    )


def describe_skipped_vault_values(scan: ProjectScan) -> str:
    total = sum(count for _path, count in scan.skipped_vault_values)
    shown = ", ".join(
        f"{safe_text(os.path.relpath(path))} ({count})"
        for path, count in sorted(scan.skipped_vault_values)[:5]
    )
    more = " ..." if len(scan.skipped_vault_values) > 5 else ""
    return (
        f"{total} !vault value(s) that Ansible reads are in a form pilfer does not "
        f"handle (it handles `key: !vault |` only): {shown}{more}"
    )


def describe_inline_other_names(scan: ProjectScan) -> str:
    shown = ", ".join(
        safe_text(os.path.relpath(path)) for path in sorted(scan.inline_other_names)[:5]
    )
    more = " ..." if len(scan.inline_other_names) > 5 else ""
    return (
        "pilfer reads inline `!vault` values only from Ansible YAML file names (.yml, .yaml, "
        f".json, or no extension); these files were not rekeyed: {shown}{more}. "
        "If they hold real values, rename the file or use ansible-vault."
    )


# A write_atomic temp: the prefix plus mkstemp's random letters, digits and
# underscores. A name with a dot after the prefix is not one of pilfer's.
_STALE_TEMP_RE = re.compile(re.escape(TEMP_PREFIX) + r"[A-Za-z0-9_]+")


def _remove_stale_temps(root: str | None = None) -> int:
    """Delete write_atomic temps a killed pilfer left behind. Returns how many.

    A temp exists only until its rename, so a leftover is never the only copy:
    the file it was meant to replace still holds its previous content. A
    leftover from a killed open holds plaintext, so open, close and rekey (dry
    runs included) remove them before anything else. A concurrent `pilfer set`
    can lose its live temp too; it then fails and leaves its vault as it was.
    .vault is walked as well, so a killed backup write does not look like
    orphaned open state. Nested git checkouts are skipped.
    """
    walk_dir = os.path.abspath(root or os.getcwd())
    skip = _SKIP_DIR_NAMES - {temp_hidden_encrypted_copies_directory_path}
    removed = 0
    for dirpath, dirnames, filenames in os.walk(walk_dir):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in skip and not _is_nested_git_checkout(os.path.join(dirpath, d))
        ]
        for name in filenames:
            if not _STALE_TEMP_RE.fullmatch(name):
                continue
            path = os.path.join(dirpath, name)
            if not is_regular_file(path):
                continue
            try:
                os.unlink(path)
                removed += 1
            except OSError as exc:
                # It may hold plaintext from a killed open. The orphan check
                # still refuses open over its markers; say why it is there.
                print(
                    f"Warning: could not remove leftover temp file "
                    f"{safe_text(rel_path(path))}: {exc.strerror}",
                    file=sys.stderr,
                )
    if removed:
        print(f"ℹ️  Removed {removed} leftover temp file(s) from an interrupted pilfer run.")
    return removed


def assert_no_orphaned_open_state(scan: ProjectScan | None = None):
    """Fail closed if a prior open left plaintext markers, sidecars, or .vault.

    Without this, deleting vaultedFileList.json after open leaves secrets in
    plaintext and a subsequent open exits 0 with 'No vault files found'.
    Whole-file opens leave no # pilfer:vault: markers, so *.pilfer-open
    sidecars are required for that case.
    """
    if session_is_open():
        return

    if scan is None:
        scan = scan_project(include_encrypted_vars=False, announce_skips=False)
    marker_files = scan.marker_files
    sidecar_files = scan.sidecar_files
    has_vault = vault_dir_has_artifacts()
    if not marker_files and not sidecar_files and not has_vault:
        return

    # Sidecars whose session list is in another directory: that session is
    # open, not lost. Send the user to close it there.
    owners = {path: session_dir_above(os.path.dirname(path)) for path in sidecar_files}
    owned = [path for path in sidecar_files if owners[path]]
    if owned:
        root = owners[owned[0]]
        files = [
            safe_text(rel_path(path[: -len(OPEN_SIDECAR_SUFFIX)]))
            for path in owned
            if owners[path] == root
        ]
        raise PilferError(
            f"A session is open in {safe_text(rel_dir(root))} and holds "
            + ", ".join(files[:5])
            + (" ..." if len(files) > 5 else "")
            + "; run 'pilfer close' there first.",
            code="session_open",
        )

    details = []
    if marker_files:
        shown = [safe_text(rel_path(path)) for path in marker_files[:5]]
        details.append(
            "leftover # pilfer:vault: markers in: "
            + ", ".join(shown)
            + (" ..." if len(marker_files) > 5 else "")
        )
    if sidecar_files:
        shown = [safe_text(rel_path(path)) for path in sidecar_files[:5]]
        details.append(
            f"leftover {OPEN_SIDECAR_SUFFIX} locks: "
            + ", ".join(shown)
            + (" ..." if len(sidecar_files) > 5 else "")
        )
    if has_vault:
        details.append(f"leftover {temp_hidden_encrypted_copies_directory_path}/ backups")
    raise PilferError(
        "Orphaned open state detected (no vaultedFileList.json session) but "
        + "; ".join(details)
        + ". These files may hold plaintext. If you still have vaultedFileList.json, "
        "put it back and run 'pilfer close'. Otherwise encrypt each file again "
        "(ansible-vault encrypt, or restore it from git), remove any # pilfer:vault: "
        "markers, delete the leftover *.pilfer-open files and .vault/, then run "
        "'pilfer open'."
    )


def prepare_project() -> None:
    """First step of open, close and rekey.

    Refuse a planted session symlink, then delete temps a killed pilfer left
    behind; one from a killed open holds plaintext.
    """
    refuse_planted_session_links()
    _remove_stale_temps()
