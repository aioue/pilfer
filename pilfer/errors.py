# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""PilferError, the terminal-safe text helpers and the capped failure list live
here so every module can use them without importing cli.py.

cli.py re-exports them; `from pilfer.cli import PilferError, safe_text` keeps working.
"""

import os


class PilferError(Exception):
    """Operational failure that should produce a non-zero exit."""


def safe_text(text: str) -> str:
    """Escape characters that are not printable so a file or key name cannot drive the terminal.

    str.isprintable covers C0 and C1 controls, bidi overrides, U+2028, zero-width
    characters and lone surrogates. Ordinary non-ASCII letters stay as they are.
    Escaping is idempotent: a backslash is left alone, so escaping an already
    escaped string changes nothing and a printed key path stays pasteable into
    `update`. The cost is that a literal `\\x1b` in a name prints the same as a
    real ESC; that is accepted because escaped output is for reading, and doubling
    backslashes made every Windows-style or regex-like name unreadable.
    """
    return _escape(text, keep="")


def safe_multiline(text: str) -> str:
    """safe_text that keeps newlines, for a message that already spans lines."""
    return _escape(text, keep="\n")


def _escape(text: str, keep: str) -> str:
    return "".join(
        char
        if char in keep
        else char
        if char.isprintable()
        else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


# Per-file failure lines printed before the rest are summarised.
MAX_FAILURE_LINES = 5
FIX_AND_RERUN = "and {n} more (fix these and run again to see the rest)"


def capped(lines: list[str], more: str) -> list[str]:
    """The first MAX_FAILURE_LINES lines, then `more` (with {n} the rest), so a mass failure stays short."""
    extra = len(lines) - MAX_FAILURE_LINES
    return lines[:MAX_FAILURE_LINES] + ([more.format(n=extra)] if extra > 0 else [])


def rel_path(path) -> str:
    """A path as messages show it: relative to the current directory when it is inside it, else unchanged."""
    text = os.fspath(path)
    if not os.path.isabs(text):
        return text
    try:
        relative = os.path.relpath(text)
    except ValueError:  # another drive on Windows
        return text
    if relative == os.pardir or relative.startswith(os.pardir + os.sep):
        return text
    return relative


def rel_dir(path) -> str:
    """A directory as messages show it: relative to the current directory, '..' steps included."""
    try:
        return os.path.relpath(os.fspath(path))
    except ValueError:
        return os.fspath(path)
