# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""pilfer delete: remove one key and its value from a closed vault file.

Works as pilfer set does (see vault_set): decrypted and encrypted in memory, under
the same lock, with the same refusals for open files, symlinks and shared YAML
nodes, and published by an atomic replace. Only text is cut, so comments, quoting
and order elsewhere survive.

The cut is checked on the result, not trusted: the new text must compose to the old
document minus exactly that one pair, or nothing is written. That also catches
the cases where the lines left behind change meaning, such as an indented comment
that a block scalar above it would swallow.

Messages never carry a value, or the text of a comment: comments in a vault are
plaintext secrets as far as pilfer knows.
"""

import os
import re
from collections.abc import Iterator
from pathlib import Path

import yaml
from ansible.parsing.vault import VaultLib

from pilfer.errors import PilferError
from pilfer.inline import block_scalar_end, canonical_node, compose
from pilfer.key_paths import PathSegment, parse_key_path
from pilfer.publish import locked_by_path, publish_vault
from pilfer.vault_secrets import VaultLabelError
from pilfer.vault_set import (
    SHARED_MESSAGE,
    after_last_line,
    compose_vault_text,
    has_merge_key,
    inline_span,
    locate_node,
    nodes_on_path,
    os_error_detail,
    publish_vault_text,
    read_unopened,
    read_vault_text,
    shared_on_path,
    shown_path,
)

_OPEN_SESSION = "edit it in a pilfer open session"


def check_deletable_path(keypath: list[PathSegment]) -> None:
    """Refuse a path that names a list item, before any file is read."""
    if isinstance(keypath[-1], int):
        raise PilferError(
            f"{shown_path(keypath)} is a list item; deleting it would renumber the items "
            f"after it; {_OPEN_SESSION}"
        )


def delete_key(
    path: str | os.PathLike, key: str, vault_password_file=None, *, check_only: bool = False
) -> int:
    """Delete one key from a whole-file vault. Returns the number of comment lines left above it.

    vault_password_file and check_only are as for vault_set.set_keys: check_only
    runs every step, the temp file beside the vault included, except the final
    replace. Every refusal and failure is a PilferError.
    """
    path = Path(path)
    keypath = parse_key_path(key)
    check_deletable_path(keypath)
    try:
        return _delete_from_vault(path, keypath, vault_password_file, check_only)
    except VaultLabelError as exc:
        raise PilferError(str(exc)) from None
    except OSError as exc:
        raise PilferError(os_error_detail(exc, path)) from None


def delete_inline_value(path: str | os.PathLike, key: str, *, check_only: bool = False) -> int:
    """Delete one inline `key: !vault |` value and its key. Returns as delete_key does.

    Needs no vault password: the file around the value is plaintext, and the value
    is dropped unread. Every byte outside the cut stays.
    """
    path = Path(path)
    keypath = parse_key_path(key)
    check_deletable_path(keypath)
    try:
        return _delete_inline(path, keypath, check_only)
    except OSError as exc:
        raise PilferError(os_error_detail(exc, path)) from None


@locked_by_path
def _delete_from_vault(path: Path, keypath: list, vault_password_file, check_only: bool) -> int:
    source = read_vault_text(path, vault_password_file)
    root = compose_vault_text(source.text)
    if not isinstance(root, yaml.MappingNode | None):
        raise PilferError("vault plaintext is not a YAML mapping")
    edited, comments = _cut(source.text, root, keypath)
    publish_vault_text(path, source, edited, action="delete", check_only=check_only)
    return comments


@locked_by_path
def _delete_inline(path: Path, keypath: list, check_only: bool) -> int:
    original = read_unopened(path)
    # update's refusals: not exactly one !vault value, a shared anchor, another form.
    span = inline_span(path, original, keypath)
    text, documents = compose(original)
    # A file can hold several YAML documents; take the one the value is in.
    offset = len(original[: span.start].decode("utf-8"))
    root = next(doc for doc in documents if offset < doc.end_mark.index)
    edited, comments = _cut(text, root, keypath)
    publish_vault(
        path,
        edited.encode("utf-8"),
        expected=original,
        action="delete",
        publish=not check_only,
    )
    return comments


def _cut(text: str, root: yaml.Node | None, keypath: list) -> tuple[str, int]:
    """text without the pair at keypath, and the number of comment lines left above it."""
    shown = shown_path(keypath)
    depth, container, node, _ = locate_node(root, keypath)
    # A mapping with a << merge: deleting a key that overrides a merged one would not
    # remove it but bring the merged value back.
    if shared_on_path(root, keypath[: depth + 1]) or has_merge_key(container):
        raise PilferError(SHARED_MESSAGE.format(shown=shown))
    if root is None or node is None or container is None:
        raise PilferError(f"{shown} does not exist", code="key_not_found")
    if not isinstance(node, yaml.ScalarNode):
        what = "mapping" if isinstance(node, yaml.MappingNode) else "list"
        if not node.value:
            raise PilferError(f"{shown} is an empty {what}, not a single value; {_OPEN_SESSION}")
        raise PilferError(
            f"{shown} is a {what}, not a single value; delete its keys one at a time, "
            f"or {_OPEN_SESSION}"
        )
    if container.flow_style:
        raise PilferError(f"{shown} is in a flow mapping; {_OPEN_SESSION}")

    index = next(i for i, (_, value) in enumerate(container.value) if value is node)
    key_start = container.value[index][0].start_mark.index
    line_start = text.rfind("\n", 0, key_start) + 1
    # False for the first key of a list item, whose line also holds the item's "- ".
    own_line = not text[line_start:key_start].strip(" ")
    start = line_start if own_line else key_start
    end = _value_end(text, node)
    comments = _comment_lines_above(text, root, line_start)

    if len(container.value) == 1:
        new_text = _leave_empty(text, root, keypath[:-1], container, start, end)
    elif own_line:
        new_text = text[:start] + text[end:]
    else:
        # `- password: x` / `  name: y` becomes `- name: y`: the next key starts in the
        # column this one did, so its indent is replaced by what is already there.
        new_text = text[:start] + text[end:].lstrip(" ")
    _check_cut(text, new_text, container, index, shown)
    return new_text, comments


def _line_end(text: str, index: int) -> int:
    newline = text.find("\n", index)
    return len(text) if newline < 0 else newline + 1


def _value_end(text: str, node) -> int:
    """Offset of the line after a scalar. Comments up to there, its last line included, go with it."""
    start, end = node.start_mark.index, node.end_mark.index
    if node.style in ("|", ">"):
        return block_scalar_end(text, start, end, lambda index: _line_end(text, index))
    return _line_end(text, end)


def _comment_lines_above(text: str, root: yaml.Node, line_start: int) -> int:
    """How many comment lines sit directly above the key's line. They are counted, never shown."""
    # Not above the end of the scalar before the line, whichever mapping or list it is
    # in: a `#` line in a block scalar is its content.
    ends = (
        after_last_line(text, node) for node in _nodes(root) if isinstance(node, yaml.ScalarNode)
    )
    floor = max((end for end in ends if end <= line_start), default=0)
    count = 0
    for line in reversed(text[floor:line_start].splitlines()):
        if not line.lstrip(" \ufeff").startswith("#"):
            break
        count += 1
    return count


def _leave_empty(text: str, root, parent: list, container, start: int, end: int) -> str:
    """text with the last pair of container replaced by `{}`.

    Without it `aws:` would be left holding null, and a play that uses it as a mapping
    (`aws | dict2items`) would fail. Written as `aws: {}` when the parent is a plain
    `aws:` line, else in the place of the cut (the top level, a list item, or a
    parent with an anchor or tag after its colon).
    """
    if parent and isinstance(parent[-1], str):
        *_, (key_node, _) = nodes_on_path(root, parent)
        colon = re.compile(r" *:").match(text, key_node.end_mark.index)
        if colon and container.start_mark.index == container.value[0][0].start_mark.index:
            return f"{text[: colon.end()]} {{}}{text[colon.end() : start]}{text[end:]}"
    removed = text[start:end]
    indent = removed[: len(removed) - len(removed.lstrip(" "))]
    newline = "\r\n" if removed.endswith("\r\n") else "\n" if removed.endswith("\n") else ""
    return f"{text[:start]}{indent}{{}}{newline}{text[end:]}"


def _check_cut(
    text: str, new_text: str, container: yaml.MappingNode, index: int, shown: str
) -> None:
    """Refuse unless new_text composes to the old documents minus the one pair."""
    refusal = PilferError(
        f"refusing to delete {shown}: the rest of the file would not read back unchanged; "
        f"{_OPEN_SESSION}"
    )
    # No secret: an inline !vault value compares by its ciphertext.
    no_secrets = VaultLib([])
    key_at = container.value[index][0].start_mark.index
    try:
        _, before = compose(text.encode("utf-8"))
        _, after = compose(new_text.encode("utf-8"))
        want = [
            canonical_node(_without_pair(document, key_at), set(), no_secrets, set())
            for document in before
        ]
        got = [canonical_node(document, set(), no_secrets, set()) for document in after]
    except (ValueError, RecursionError):
        raise refusal from None
    if want != got:
        raise refusal


def _without_pair(root: yaml.Node, key_at: int) -> yaml.Node:
    """root with the pair whose key starts at offset key_at taken out, in place."""
    for node in _nodes(root):
        if isinstance(node, yaml.MappingNode):
            node.value = [pair for pair in node.value if pair[0].start_mark.index != key_at]
    return root


def _nodes(root: yaml.Node) -> Iterator[yaml.Node]:
    """Every node of a composed document, once each. A caller may edit the one it holds."""
    stack, seen = [root], set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        if isinstance(node, yaml.MappingNode):
            stack.extend(part for pair in node.value for part in pair)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
