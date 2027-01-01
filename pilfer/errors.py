# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""PilferError, the terminal-safe text helpers and the capped failure list live
here so every module can use them without importing cli.py.

cli.py re-exports them; `from pilfer.cli import PilferError, safe_text` keeps working.
"""

import json
import os
import sys

# Failure codes a script can test without parsing English. Each names the exit
# status of the commands that change or read a value (open, close, rekey, set,
# create, update, delete, get); anything without a code of its own is "error", exit 1. 2 stays
# argparse's usage error. find-keys and status keep their older contract (any
# error is exit 2) and report the code only in --json output.
EXIT_STATUS = {
    "error": 1,
    "usage": 2,
    "no_password": 3,
    "session_open": 4,
    "key_not_found": 5,
    "ambiguous_key": 6,
    "no_session": 7,
    "key_exists": 8,
    "interrupted": 130,
}


class PilferError(Exception):
    """Operational failure that should produce a non-zero exit.

    code is a key of EXIT_STATUS. files names the files the failure is about
    (the copies of an ambiguous key, the files that could not be read), for
    --json output. Neither may carry a secret value: the message rule applies.
    """

    def __init__(self, message: str = "", *, code: str = "error", files=()):
        super().__init__(message)
        self.code = code if code in EXIT_STATUS else "error"
        self.files = [os.fspath(name) for name in files]


def error_code(exc: BaseException) -> str:
    """The failure code of any exception: a PilferError's own, else "error"."""
    return exc.code if isinstance(exc, PilferError) else "error"


def print_failure(message: str, code: str, files=(), *, as_json: bool, prefix: str) -> None:
    """Report the failure that ends a command: prose on stderr, or with --json one line on stdout.

    The JSON line goes to stdout, not stderr, so that under --json stdout is
    nothing but JSON: a script reads one stream and tells a failure from a
    result by its "error" key, while stderr keeps the per-file warnings in
    prose. get, whose stdout is the secret, has no --json, so a failure is
    never written into the pipe that carries a value.
    message is the same text the prose view prints, which never holds a value.
    Default ensure_ascii, as find-keys --json: control and bidi characters in a
    file or key name arrive as \\u escapes.
    """
    if as_json:
        record = {"error": message, "code": code, "files": [os.fspath(name) for name in files]}
        print(json.dumps(record))
    else:
        print(f"{prefix}{safe_multiline(message)}", file=sys.stderr)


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
