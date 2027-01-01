# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""pilfer set and create: write scalar values, by key path, in a closed whole-file vault.

Decrypts and encrypts in memory, so plaintext never touches disk. The
destination is replaced only after the new ciphertext is complete and decrypts
back to the edited text, via a same-directory temp file and os.replace.

`ansible-vault encrypt` on an existing path shreds that file before the new
ciphertext is written (ansible/ansible#87679, open as of 2026-11). This module
never encrypts in place, so a failed encrypt leaves the original ciphertext.

`pilfer open` writes a *.pilfer-open sidecar next to each target before the
plaintext, so a sidecar or a plaintext file means a session is open. set refuses
both rather than walking vaultedFileList.json.

The new ciphertext is made with the secret that decrypts the old one, under
its `$ANSIBLE_VAULT;1.2;AES256;<label>` label, as ansible-vault edit does
(vault_secrets.encrypt_like). VaultLib.encrypt writes 1.1 unless it is given
the vault_id, and a dropped label changes which --vault-id ansible-vault later
matches.

Ansible runs Jinja over vaulted strings: a vaulted "ab{{ 7*6 }}cd" reaches a play
as ab42cd (checked on ansible-core 2.21). A value that contains a Jinja delimiter
is therefore written as `!unsafe "..."`, which Ansible leaves literal when the
text still loads as a string. `!unsafe` re-resolves the scalar, so `!unsafe "0123"`
becomes the integer 83. An existing !unsafe tag is kept only when Ansible would
still load the new text as that string. Otherwise the tag is dropped and the
value is a plain quoted scalar. A value that needs !unsafe and would not stay a
string is refused. Other values stay plain double-quoted scalars, the form line
readers such as homelab's ha_token.py parse.
"""

import copy
import getpass
import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml
from ansible.parsing.vault import VaultLib
from yaml.parser import ParserError
from yaml.scanner import ScannerError

from pilfer.errors import PilferError
from pilfer.inline import (
    block_newline,
    compose,
    compose_as_ansible,
    find_inline_vault_spans,
    format_encrypted_block,
    is_whole_file_vault,
    normalize_whole_file_vault,
    yaml_double_quoted,
)
from pilfer.key_paths import (
    IDENTIFIER_RE,
    MERGE_TAG,
    parse_key_path,
    render_key_path,
    walk_keys,
)
from pilfer.publish import locked_by_path, publish_vault
from pilfer.session import open_sidecar_path, read_capped
from pilfer.vault_secrets import (
    RoundTripError,
    VaultLabelError,
    encrypt_like,
    load_vault,
    vault_label,
)

UNSAFE_TAG = "!unsafe"
# The value a check-only run uses when the real one has not been read yet (or
# must not be): a dry run, or the refusal check before a prompt.
CHECK_PLACEHOLDER = "pilfer-set-check-placeholder"
# Printed by a dry run (set and update) that used CHECK_PLACEHOLDER, so the
# "would update" line is not read as a check of a value nobody supplied.
DRY_RUN_UNCHECKED = "The value was not checked: stdin was not read."


def result_record(file: str, key: str, action: str, dry_run: bool, value_checked: bool) -> dict:
    """What set --json and update --json print on success. Names only, never the value.

    action is "added", "updated" or "unchanged", for a dry run too: dry_run true
    says nothing was written. value_checked is false for a dry run that read no
    value (the DRY_RUN_UNCHECKED case).
    """
    return {
        "file": file,
        "key": key,
        "action": action,
        "dry_run": dry_run,
        "value_checked": value_checked,
    }


# Large enough for a certificate or key bundle; small enough that a mistaken
# `< /dev/zero` or a pasted log is refused instead of read into memory.
MAX_STDIN_VALUE_BYTES = 1024 * 1024


class _Unsafe(str):
    """A string read from an !unsafe scalar, so the round-trip check can see the tag."""


class _SetLoader(yaml.SafeLoader):
    """SafeLoader that also reads Ansible's !unsafe, so vaults that use it can be edited.

    Pure Python, not CSafeLoader: the edit slices the text at the composer's marks,
    and the check below must parse with the same rules that produced them.
    """


def _construct_unsafe(loader: yaml.SafeLoader, node: yaml.Node):
    if isinstance(node, yaml.ScalarNode):
        return _Unsafe(loader.construct_scalar(node))
    # Ansible also accepts !unsafe on a list or mapping. Its items are left as
    # they are by set, so building them plainly is enough for the comparison.
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_mapping(node, deep=True)


# add_constructor on the subclass copies the table; yaml.SafeLoader is untouched.
_SetLoader.add_constructor(UNSAFE_TAG, _construct_unsafe)


def set_keys(
    path: str | os.PathLike,
    values: Mapping[str, str],
    vault_password_file=None,
    *,
    check_only: bool = False,
    create: bool = True,
    replace: bool = True,
) -> dict[str, str]:
    """Insert or replace scalars, by key path, in one encrypt. Returns key -> added/updated/unchanged.

    vault_password_file is a password file or script path, a
    pilfer.vault_secrets.VaultSources, or a VaultLib already loaded. None uses
    Ansible's config as of import, then pilfer's fallback paths.

    All keys land in one write, so a crash cannot leave some of them set. A new
    key is appended at the end. A key may be a Jinja path (`aws.prod.key`,
    `users[0].password`); missing mappings along it are created. create=False
    refuses a key that does not exist (pilfer update), and replace=False one that
    does (pilfer create), whatever its value. If nothing changes, the
    file bytes are left alone so git does not see a new vault blob. Error
    messages never contain a value or a decrypted line. Every refusal and
    failure is a PilferError.

    check_only runs every step except the final os.replace: the edit, the encrypt
    and round-trip, and writing the ciphertext to a temp file in the vault's
    directory, which is then removed. An edit that does not change the text still
    writes that temp, so a read-only directory or a full disk is reported before
    the real call. A caller can learn before an irreversible action (minting a
    token) whether the write will be refused. Pass a placeholder shaped like the
    real value. A concurrent change between the check and the real call is still
    refused then.
    """
    path = Path(path)
    if not values:
        raise PilferError("no keys to set")
    for key, value in values.items():
        # parse_key_path never quotes the key: the key slot is where a pasted secret shows up.
        parse_key_path(key)
        _check_value(key, value)

    try:
        return _set_keys(path, values, vault_password_file, check_only, create, replace)
    except VaultLabelError as exc:
        raise PilferError(str(exc)) from None
    except OSError as exc:
        # Callers in scripts catch PilferError; an unreadable password file or an
        # unwritable directory must not escape as a bare PermissionError.
        raise PilferError(os_error_detail(exc, path)) from None


def os_error_detail(exc: OSError, path: Path) -> str:
    """Name the file and the OS reason only. A failed write on a descriptor has no filename."""
    if not exc.strerror:
        return str(exc)
    if exc.filename is None:
        return f"{exc.strerror} while writing {path}"
    return f"{exc.strerror}: {exc.filename}"


# A key can be any length, and a refusal quotes it. Clip what is shown.
_SHOWN_KEY_CHARS = 80


def _clip(text: str) -> str:
    return text if len(text) <= _SHOWN_KEY_CHARS else text[:_SHOWN_KEY_CHARS] + "…"


def shown_path(path: list) -> str:
    return _clip(render_key_path(path))


def _check_new_top_name(top: str) -> None:
    """Refuse a top-level name that a playbook could not ask for by name.

    Applied only when the key is missing and would be created: an existing key
    (find-keys prints `['a.b'].c`) must stay updatable whatever its name.
    """
    if not IDENTIFIER_RE.fullmatch(top):
        raise PilferError("refusing key; a top-level name must be a YAML identifier")
    # YAML 1.1 reads yes/no/on/off/true/false/null keys as bools or None, so
    # `yes: x` would never be the key "yes" a playbook asks for.
    if yaml.safe_load(top) != top:
        raise PilferError("refusing key; YAML reads it as a bool or null, not a name")


@locked_by_path
def _set_keys(
    path: Path,
    values: Mapping[str, str],
    vault_password_file,
    check_only: bool,
    create: bool,
    replace: bool,
) -> dict[str, str]:
    """The edit itself. No sidecar recheck before the write is needed: this holds
    vault_file_lock from its first read, and open writes its sidecar under it.
    """
    source = read_vault_text(path, vault_password_file)
    text = source.text
    actions = {}
    edited = text
    for key, value in values.items():
        edited, actions[key] = _edit_plaintext(edited, key, value, create=create, replace=replace)
    if edited == text:
        if check_only:
            # A no-op edit used to return before the temp write, so a placeholder
            # that already matched the stored value reported success on a
            # read-only directory.
            publish_vault(
                path, source.original, expected=source.original, action="set", publish=False
            )
        return actions
    publish_vault_text(path, source, edited, action="set", check_only=check_only)
    return actions


@dataclass
class _VaultText:
    """A closed whole-file vault as read: its bytes, its text and what decrypted it."""

    original: bytes
    normalized: bytes
    vault: VaultLib
    text: str


def read_vault_text(path: Path, vault_password_file) -> _VaultText:
    """Read and decrypt a closed vault in memory. Shared by set and delete.

    The caller holds vault_file_lock from here to publish_vault_text.
    """
    original = _read_closed_vault(path)
    normalized = normalize_whole_file_vault(original)
    # Before the password loads: a label that cannot be written back is refused as such.
    vault_label(normalized)
    if isinstance(vault_password_file, VaultLib):
        vault = vault_password_file
    else:
        vault = load_vault(vault_password_file)
    try:
        # Decrypt the bytes just read, not the path, so the compare-before-replace
        # in publish_vault_text is against exactly the ciphertext this edit is based on.
        text = vault.decrypt(normalized).decode("utf-8")
    except UnicodeDecodeError:
        raise PilferError(f"{path} did not decrypt to UTF-8") from None
    except Exception:
        raise PilferError(f"could not decrypt {path} with this vault password") from None
    return _VaultText(original, normalized, vault, text)


def publish_vault_text(
    path: Path, source: _VaultText, edited: str, *, action: str, check_only: bool
) -> None:
    """Encrypt edited as source was encrypted and replace the vault, unless check_only."""
    try:
        ciphertext = encrypt_like(source.vault, edited.encode("utf-8"), source.normalized)
    except RoundTripError:
        raise PilferError(f"encryption did not round-trip; {path} unchanged") from None
    except Exception as exc:
        # Ansible's messages here do not quote plaintext, but name only the type:
        # the contract is that no PilferError carries vault content.
        raise PilferError(f"could not encrypt {path} ({type(exc).__name__}); unchanged") from None
    # encrypt_like already proved the ciphertext decrypts to plaintext with the
    # secret it was made with (RoundTripError above), so no second decrypt here.
    publish_vault(path, ciphertext, expected=source.original, action=action, publish=not check_only)


def read_unopened(path: Path) -> bytes:
    """Refuse symlinks, non-files and files open in a pilfer session; return the bytes."""
    if path.is_symlink():
        # os.replace would turn the link into a regular file.
        raise PilferError(f"refusing to edit symlink {path}")
    if not path.is_file():
        raise PilferError(f"not a vault file: {path}")
    if os.path.exists(open_sidecar_path(str(path))):
        raise PilferError(
            f"{path} is open in a pilfer session; run 'pilfer close' first",
            code="session_open",
            files=[path],
        )
    return read_capped(path, "vault file")


def _read_closed_vault(path: Path) -> bytes:
    """Like read_unopened, and also refuse plaintext on disk. Returns ciphertext bytes."""
    original = read_unopened(path)
    if not is_whole_file_vault(original):
        # A file pilfer opened has its sidecar, refused above. This one was
        # never encrypted, or was decrypted by something other than pilfer.
        message = f"{path} is not a whole-file vault; refusing to write plaintext."
        if find_inline_vault_spans(original):
            message += (
                " It holds inline !vault values: change those in a "
                "'pilfer open --include-encrypted-vars' session or, for an existing key, "
                "'pilfer update KEY --include-encrypted-vars'."
            )
        else:
            message += " set and create edit whole-file vaults only."
        raise PilferError(message)
    return original


def _ansible_keeps_string(value: str) -> bool:
    """True when Ansible's !unsafe constructor still yields this exact string.

    The constructor resolves the scalar again, so quotes do not protect 0123,
    yes, null, or a date. A plain JSON-quoted scalar does not take that path.
    """
    from ansible.parsing.yaml.loader import AnsibleLoader

    rendered = json.dumps(value, ensure_ascii=False)
    try:
        loaded = AnsibleLoader(f"k: !unsafe {rendered}\n").get_single_data()
    except Exception:
        return False
    if not isinstance(loaded, dict):
        return False
    got = loaded.get("k")
    return isinstance(got, str) and got == value


def _load(text: str):
    # _SetLoader is a SafeLoader subclass; it adds only the !unsafe constructor.
    return yaml.load(text, Loader=_SetLoader)  # nosec B506 - a SafeLoader subclass


_MISSING = object()


def _value_at(obj, path: list):
    """The loaded value at path, or _MISSING."""
    for segment in path:
        try:
            obj = obj[segment]
        except (KeyError, IndexError, TypeError):
            return _MISSING
    return obj


def _assign(obj, path: list, value) -> None:
    """Set value at path in a loaded structure, creating mappings for missing names."""
    for segment in path[:-1]:
        obj = obj[segment] if isinstance(segment, int) else obj.setdefault(segment, {})
    obj[path[-1]] = value


def locate_node(root, path: list):
    """Walk path through the composed document.

    Returns (depth, container, target, loaded_path). target is the node at the
    whole path, or None when a name is missing: depth is then the first missing
    segment and container the mapping that should hold it (None for an empty
    document). Refuses a parent that is not a mapping or list, a list index out of
    range, and duplicate keys, none of which can be edited safely.

    loaded_path is path with each name replaced by the key the loader makes from its
    node: YAML 1.1 reads a key such as yes, on, null or 1 as a bool, None or int, so
    the loaded mapping holds True where the path says "yes". Names that do not exist
    yet, and everything after them, stay as written.
    """
    loader = _SetLoader("")
    resolved: list = []
    try:
        node = root
        for depth, segment in enumerate(path):
            if node is None:
                return depth, None, None, resolved + path[depth:]
            where = shown_path(path[:depth]) if depth else "the document"
            if isinstance(segment, int):
                if not isinstance(node, yaml.SequenceNode):
                    raise PilferError(f"{where} is not a list; refusing to index it")
                if segment >= len(node.value):
                    raise PilferError(
                        f"{where} has {len(node.value)} item(s); index {segment} is out of range"
                    )
                child = node.value[segment]
                resolved.append(segment)
            else:
                if not isinstance(node, yaml.MappingNode):
                    raise PilferError(f"{where} is not a mapping; refusing to replace it")
                # The composer keeps duplicate keys that safe_load would silently collapse.
                matches = [
                    (key, value)
                    for key, value in node.value
                    if isinstance(key, yaml.ScalarNode)
                    and key.value == segment
                    # construct_object on a "<<" key raises a ConstructorError that
                    # quotes plaintext; leave it unmatched so the caller's merge
                    # refusal (which names no plaintext) applies.
                    and key.tag != _MERGE_TAG
                ]
                if len(matches) > 1:
                    raise PilferError(
                        f"{shown_path(path[: depth + 1])} appears {len(matches)} times; "
                        "refusing to guess"
                    )
                if not matches:
                    return depth, node, None, resolved + path[depth:]
                try:
                    resolved.append(loader.construct_object(matches[0][0]))
                except Exception:
                    # An unknown tag, or a key such as 2023-02-30. The exception quotes
                    # the key's line, and so the value.
                    raise PilferError(
                        f"{shown_path(path[: depth + 1])} is a key pilfer cannot read "
                        "(a custom tag or an invalid date); edit it in a pilfer open session"
                    ) from None
                child = matches[0][1]
            if depth == len(path) - 1:
                return depth, node, child, resolved
            node = child
        raise AssertionError("empty path")  # parse_key_path never returns one
    finally:
        loader.dispose()


_MERGE_TAG = "tag:yaml.org,2002:merge"

# One message for every anchor, alias and << merge refusal.
SHARED_MESSAGE = (
    "{shown} touches a YAML anchor, alias or << merge; edit it in a pilfer open session"
)


def has_merge_key(node) -> bool:
    """True if a mapping node has a `<<` merge key: a key missing from its own pairs may come from it."""
    return isinstance(node, yaml.MappingNode) and any(
        isinstance(key, yaml.ScalarNode) and key.tag == MERGE_TAG for key, _ in node.value
    )


def shared_on_path(root, path: list):
    """True if a node on the path to the edit is reached through an alias too.

    The composer returns the same node object for an anchor and each alias of
    it, so a node with more than one parent reference is shared. Neither path's
    round-trip check catches an edit through one: the copy it compares against keeps
    the sharing, so `prod: *d` edited at prod.token would silently change d too.
    """
    refs: dict[int, int] = {}
    seen: set[int] = set()
    stack = [root] if root is not None else []
    while stack:
        node = stack.pop()
        if isinstance(node, yaml.MappingNode):
            children = [part for pair in node.value for part in pair]
        elif isinstance(node, yaml.SequenceNode):
            children = list(node.value)
        else:
            children = []
        for child in children:
            refs[id(child)] = refs.get(id(child), 0) + 1
            if id(child) not in seen:
                seen.add(id(child))
                stack.append(child)
    node = root
    for segment in path:
        if node is None:
            return False
        if isinstance(segment, int) and isinstance(node, yaml.SequenceNode):
            child = node.value[segment] if segment < len(node.value) else None
        elif isinstance(node, yaml.MappingNode):
            child = next(
                (
                    value
                    for key, value in node.value
                    if isinstance(key, yaml.ScalarNode) and key.value == segment
                ),
                None,
            )
        else:
            return False
        if child is not None and refs.get(id(child), 0) > 1:
            return True
        node = child
    return False


def nodes_on_path(root, path: list):
    """Yield (key node or None, value node) for each segment of a path that exists."""
    node = root
    for segment in path:
        if isinstance(segment, int):
            key, node = None, node.value[segment]
        else:
            key, node = next(
                pair
                for pair in node.value
                if isinstance(pair[0], yaml.ScalarNode) and pair[0].value == segment
            )
        yield key, node


_EMPTY_BRACES_RE = re.compile(r"\{ *\}")


def _open_empty_braces(text: str, root, parent: list, container) -> tuple[str, int, int] | None:
    """Make room for block keys where a mapping is written `{}`, which is what delete leaves.

    Returns (text without the braces, offset for the new lines, their indent), or None
    when container is not such a mapping or block keys cannot go there: inside another
    flow collection, or at the top level after `---`, an anchor or a tag. A comment on
    the line of the braces stays there.
    """
    if container is None or not container.flow_style:
        return None
    on_path = [(None, root), *nodes_on_path(root, parent)]
    end = container.end_mark.index
    # Not the start mark: that is at the anchor or tag, when there is one.
    start = text.rfind("{", container.start_mark.index, end)
    if not _EMPTY_BRACES_RE.fullmatch(text, start, end) or any(
        node.flow_style for _, node in on_path[:-1]
    ):
        return None
    # After a byte order mark, which stays the first character of the file.
    line_start = text.rfind("\n", 0, start) + 1 or int(text.startswith("\ufeff"))
    newline = text.find("\n", end)
    line_end = len(text) if newline < 0 else newline + 1
    before, after = text[line_start:start], text[end:line_end]
    if not before.strip(" "):
        # `{}` alone on its line: the keys replace it.
        indent = len(before)
        line = before + after.lstrip(" ") if after.strip() else ""
    elif parent:
        # `aws: {}` or `- {}`: the keys go under that line, deeper than the key or dash.
        key, outer = on_path[-1][0], on_path[-2][1]
        indent = (key or outer).start_mark.column + 2
        line = before.rstrip(" ") + after
    else:
        return None
    return text[:line_start] + line + text[line_end:], line_start + len(line), indent


def after_last_line(text: str, node: yaml.Node) -> int:
    """Offset of the line after node's last value, where a new sibling key goes.

    Descends to the last scalar or flow collection, since a block collection's own
    end mark can sit past trailing comments. Inserting after that line keeps an
    inline comment on it. A last child that is an alias reports its anchor's marks,
    so the key can land in the wrong place; the round-trip check then refuses it.
    """
    while (
        isinstance(node, yaml.MappingNode | yaml.SequenceNode)
        and not node.flow_style
        and node.value
    ):
        node = node.value[-1][1] if isinstance(node, yaml.MappingNode) else node.value[-1]
    end = node.end_mark.index
    if end > 0 and text[end - 1] == "\n":
        return end
    newline = text.find("\n", end)
    return len(text) if newline < 0 else newline + 1


def _yaml_key(name: str) -> str:
    """A mapping key as YAML text: plain when YAML reads it back as the same string."""
    if IDENTIFIER_RE.fullmatch(name) and yaml.safe_load(name) == name:
        return name
    return json.dumps(name, ensure_ascii=False)


def compose_vault_text(text: str) -> yaml.Node | None:
    """The one YAML document in a vault's plaintext, or None when it is empty.

    YAML errors quote the offending line, which is vault plaintext, so their
    detail is dropped.
    """
    try:
        root = yaml.compose(text, Loader=_SetLoader)
        # "---" alone (a fresh vault) composes to an empty null scalar, not None;
        # treat it like an empty document. A literal "null" has a value and still refuses.
        if (
            isinstance(root, yaml.ScalarNode)
            and root.tag == "tag:yaml.org,2002:null"
            and root.value == ""
        ):
            root = None
    except Exception as exc:
        # Editing needs exact marks, so a tab Ansible tolerates still refuses here.
        # Only a scan/parse failure gets this message: an unknown tag, a nested
        # !vault, a bad date or several documents fail for other reasons.
        if isinstance(exc, ScannerError | ParserError) and compose_as_ansible(text) is not None:
            raise PilferError(
                "pilfer's YAML parser rejects this vault plaintext, though Ansible reads it "
                "(often a tab where YAML wants a space); replace the tab with spaces "
                "(edit it with ansible-vault edit)"
            ) from None
        raise PilferError("vault plaintext is not a single valid YAML document") from None
    return root


def _edit_plaintext(
    text: str, key: str, value: str, *, create: bool = True, replace: bool = True
) -> tuple[str, str]:
    path = parse_key_path(key)
    shown = shown_path(path)
    root = compose_vault_text(text)
    # Constructors raise plain ValueError too (a "2023-02-30" date names its digits), so
    # catch every Exception here and in the round-trip load below, and drop the detail.
    try:
        old = _load(text)
    except Exception:
        raise PilferError("vault plaintext is not a single valid YAML document") from None
    if old is None:
        old = {}
    if not isinstance(old, dict) or not isinstance(root, yaml.MappingNode | None):
        raise PilferError("vault plaintext is not a YAML mapping")

    depth, container, node, loaded_path = locate_node(root, path)
    if node is not None and not replace:
        # Before the refusals below: a mapping, or a value under an anchor, exists too.
        raise PilferError(
            f"{shown} already exists; to replace its value run: pilfer update --file FILE KEY",
            code="key_exists",
        )
    # The names a create adds below the deepest mapping that exists. A list index
    # among them refuses below, as a list cannot be created.
    new_names = [segment for segment in path[depth:] if isinstance(segment, str)]
    # A shared node (an anchor used by an alias or a << merge elsewhere) cannot be
    # edited in place, and a key a << merge supplies is not in the mapping's own pairs.
    if shared_on_path(root, path[: depth + 1] if node is None else path) or (
        node is None and has_merge_key(container)
    ):
        raise PilferError(SHARED_MESSAGE.format(shown=shown))
    opened = None
    if node is None:
        if not create:
            raise PilferError(f"{shown} does not exist")
        if len(new_names) != len(path) - depth:
            raise PilferError(
                f"refusing to create {shown}: a list cannot be created here; "
                "edit it in a pilfer open session"
            )
        if not depth:
            _check_new_top_name(new_names[0])
        opened = _open_empty_braces(text, root, path[:depth], container)
        if container is not None and container.flow_style and opened is None:
            where = shown_path(path[:depth]) if depth else "the document"
            raise PilferError(
                f"refusing to add to {where}: it is a flow mapping; "
                "edit it in a pilfer open session"
            )

    # Ansible's own test (lazy import: ansible.template is slow to load), so
    # a "#jinja2:" header is tagged too, not only {{ {% {#.
    from ansible.template import Templar

    unsafe = Templar().is_possibly_template(value)
    tagged = False
    if node is not None:
        if not isinstance(node, yaml.ScalarNode) or node.style in ("|", ">"):
            what = (
                "a mapping, not a single value"
                if isinstance(node, yaml.MappingNode)
                else "a list, not a single value"
                if isinstance(node, yaml.SequenceNode)
                else "a block scalar"
            )
            raise PilferError(f"{shown} is {what}; edit it in a pilfer open session")
        tagged = node.tag == UNSAFE_TAG
    # !unsafe re-resolves the scalar as a plain YAML value. Keep the tag only
    # when Ansible would still load this string. Call the loader only when the
    # tag would otherwise be written.
    if unsafe or tagged:
        stays = _ansible_keeps_string(value)
        if unsafe and not stays:
            raise PilferError(
                f"refusing to write {shown}: !unsafe would change the value Ansible loads"
            )
        unsafe = unsafe or (tagged and stays)
    if node is not None and _value_at(old, loaded_path) == value and tagged == unsafe:
        return text, "unchanged"
    # A double-quoted scalar, so YAML 1.1 does not coerce yes/no/numbers; non-printable
    # characters are escaped, the same rendering pilfer open uses.
    rendered = yaml_double_quoted(value)
    if unsafe:
        rendered = f"{UNSAFE_TAG} {rendered}"
    if node is not None:
        # Replace only the scalar's span, so an inline comment on the line survives.
        # The span starts at a tag or anchor when there is one, so a kept !unsafe is
        # written again above and an anchor is dropped (an alias to it then fails
        # the reload below).
        start, end = node.start_mark.index, node.end_mark.index
        if text[start - 1] not in " \t":
            # An empty value ("key:") marks the position right after the colon.
            rendered = f" {rendered}"
        new_text = text[:start] + rendered + text[end:]
        action = "updated"
    else:
        # A missing name goes after the mapping's last line, indented like its keys;
        # missing parents above it are created as nested mappings. At the top level
        # that is the end of the file. Match the file's line endings, so a CRLF vault
        # does not end up mixed.
        newline = "\r\n" if "\r\n" in text else "\n"
        if opened:
            text, position, indent = opened
        elif depth:
            indent = container.value[0][0].start_mark.column
            position = after_last_line(text, container)
        else:
            indent = 0
            position = len(text)
        names = new_names
        lines = [" " * (indent + 2 * i) + f"{_yaml_key(name)}:" for i, name in enumerate(names)]
        lines[-1] += f" {rendered}"
        separator = newline if position and text[position - 1] not in "\n\ufeff" else ""
        new_text = (
            f"{text[:position]}{separator}" + newline.join(lines) + f"{newline}{text[position:]}"
        )
        action = "added"

    # Reload and compare: if the edit does not read back as exactly the intended
    # data, refuse rather than store a different secret.
    try:
        new = _load(new_text)
    except Exception:
        raise PilferError(f"refusing to write {shown}: edit did not produce valid YAML") from None
    expected = copy.deepcopy(old)
    wanted = _Unsafe(value) if unsafe else value
    _assign(expected, loaded_path, wanted)
    # A plain str and an _Unsafe compare equal, so the edited value's tag is checked apart.
    try:
        kept = new == expected and type(_value_at(new, loaded_path)) is type(wanted)
    except RecursionError:  # a recursive anchor (&a [*a]) compares forever
        kept = False
    if not kept:
        raise PilferError(
            f"refusing to write {shown}: YAML round-trip did not preserve the value or other keys"
        )
    return new_text, action


def update_inline_value(
    path: str | os.PathLike,
    key: str,
    value: str,
    vault: VaultLib,
    *,
    check_only: bool = False,
) -> str:
    """Replace one inline `key: !vault |` value, re-encrypted under its existing label.

    Only that value's block is rewritten; every other byte of the file stays, so
    git sees one changed value. Same refusals and error contract as set_keys:
    messages never carry a value. check_only stops before the final os.replace.
    """
    path = Path(path)
    _check_value(key, value)
    keypath = parse_key_path(key)
    try:
        return _update_inline(path, keypath, value, vault, check_only)
    except OSError as exc:
        raise PilferError(os_error_detail(exc, path)) from None


def _check_value(key: str, value: str) -> None:
    if not isinstance(value, str):
        raise PilferError(f"the value for {_clip(key)} must be a string")
    if value == "":
        raise PilferError(f"refusing an empty value for {_clip(key)}")
    if "\0" in value:
        raise PilferError(f"refusing a value for {_clip(key)} that contains NUL")


def inline_span(path: Path, original: bytes, keypath: list):
    """The `key: !vault |` span for keypath in an inline-vault file's bytes.

    Shared by update (to rewrite it) and get (to read it). Refuses a key that is
    not exactly one inline !vault value, a value under a shared anchor, and a form
    that is not a `!vault |` block. Messages never carry a value.
    """
    shown = shown_path(keypath)
    try:
        text, documents = compose(original)
    except ValueError as exc:
        raise PilferError(f"{path}: {exc}") from None
    hits = [
        found
        for document in documents
        for found in walk_keys(document)
        if found.path == keypath and found.value_node.tag == "!vault"
    ]
    if len(hits) != 1:
        raise PilferError(
            f"{shown} is not a single inline !vault value in {path}"
            if not hits
            else f"{shown} appears {len(hits)} times in {path}; refusing to guess"
        )
    # Same refusal as the whole-file path: a value under a shared anchor (&db
    # reused by *db or a << merge) cannot be rewritten in place.
    if any(shared_on_path(document, keypath) for document in documents):
        raise PilferError(SHARED_MESSAGE.format(shown=shown))
    offset = len(text[: hits[0].value_node.start_mark.index].encode("utf-8"))
    spans = [s for s in find_inline_vault_spans(original) if s.start <= offset < s.end]
    if len(spans) != 1:
        # `key: !vault "..."` and list items have no `!vault |` block to rewrite.
        raise PilferError(f"{shown} in {path} is not in the `!vault |` block form pilfer rewrites")
    return spans[0]


@locked_by_path
def _update_inline(path: Path, keypath: list, value: str, vault: VaultLib, check_only: bool) -> str:
    shown = shown_path(keypath)
    original = read_unopened(path)
    span = inline_span(path, original, keypath)
    try:
        current = vault.decrypt(span.ciphertext)
    except Exception:
        raise PilferError(f"could not decrypt {shown} in {path} with this vault password") from None
    # Same value: leave the file alone, so git sees no new vault blob and the
    # mtime stays. Compared in memory only.
    if current == value.encode("utf-8"):
        return "unchanged"
    try:
        ciphertext = encrypt_like(vault, value.encode("utf-8"), span.ciphertext)
    except RoundTripError:
        raise PilferError(f"encryption did not round-trip; {path} unchanged") from None
    except VaultLabelError as exc:
        raise PilferError(str(exc)) from None
    except Exception as exc:
        raise PilferError(f"could not encrypt {path} ({type(exc).__name__}); unchanged") from None
    block = format_encrypted_block(
        ciphertext,
        span.line_prefix,
        span.body_indent,
        block_newline(span.encrypted),
    )
    edited = original[: span.start] + block + original[span.end :]
    publish_vault(path, edited, expected=original, action="update", publish=not check_only)
    return "updated"


def warn_value_on_argv(args) -> None:
    """Warn on stderr when VALUE came from the command line (set, create and update)."""
    if getattr(args, "value", None) is not None:
        print(
            "pilfer: warning: VALUE on the command line is visible in ps and shell "
            "history; omit it to read the value from stdin, which is safer",
            file=sys.stderr,
        )


def read_value(key: str) -> str:
    """Read a value for `pilfer set`, `create` and `update` without putting it on the command line.

    A terminal gets a no-echo prompt. Piped or redirected input is read whole and
    one trailing line ending is dropped, so `echo "$TOKEN" | pilfer set ...` stores
    the token without a newline; a value that must end in a newline cannot come in
    this way. argv is visible in `ps` and lands in shell history; stdin is neither.
    """
    stdin = sys.stdin
    if stdin is None:
        raise PilferError(f"no value for {_clip(key)}: pass it on stdin")
    if stdin.isatty():
        try:
            return getpass.getpass(f"Value for {_clip(key)} (input hidden): ")
        except EOFError:
            raise PilferError(f"no value for {_clip(key)}") from None
    data = stdin.buffer.read(MAX_STDIN_VALUE_BYTES + 1)
    if not data:
        # Nothing piped (</dev/null, cron, a closed pipe): say how to give one.
        raise PilferError(
            f"no value for {_clip(key)}: stdin is not a terminal and is empty. "
            "Pipe the value on stdin"
        )
    if len(data) > MAX_STDIN_VALUE_BYTES:
        raise PilferError(f"value for {_clip(key)} on stdin is over {MAX_STDIN_VALUE_BYTES} bytes")
    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError:
        # The exception text quotes the offending byte.
        raise PilferError(f"value for {_clip(key)} on stdin is not UTF-8") from None
    return value.removesuffix("\n").removesuffix("\r") if value.endswith("\n") else value


def _scalar_text(node: yaml.Node, shown: str) -> bytes:
    """The text of a scalar node as YAML would read it back, UTF-8 encoded.

    A string is its exact text; an int, float or bool is rendered the way YAML
    writes it (5432, 1.5, true). Null, a mapping, a list and any other type are
    refused, and the message never carries the value.
    """
    if isinstance(node, yaml.MappingNode):
        raise PilferError(f"{shown} is a mapping, not a single value")
    if isinstance(node, yaml.SequenceNode):
        raise PilferError(f"{shown} is a list, not a single value")
    loader = _SetLoader("")
    try:
        value = loader.construct_object(node)
    except Exception:
        # Never the cause: a constructor error can quote the scalar.
        raise PilferError(f"{shown} is not a string, number or boolean") from None
    finally:
        loader.dispose()
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, bool):
        return b"true" if value else b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, float):
        # The SafeDumper's own float form (1.5, 1.0e+20, .inf): read back as a float.
        return yaml.safe_dump(value).splitlines()[0].encode("ascii")
    if value is None:
        raise PilferError(f"{shown} is null, not a value")
    raise PilferError(f"{shown} is not a string, number or boolean")


def read_whole_file_value(path: str | os.PathLike, key: str, vault: VaultLib) -> bytes:
    """The scalar at a key path in a whole-file vault, decrypted in memory only.

    Same location rules and refusals as set_keys (a shared anchor, alias or
    << merge, a duplicate key, a list index out of range). Nothing is written.
    """
    path = Path(path)
    keypath = parse_key_path(key)
    shown = shown_path(keypath)
    try:
        normalized = normalize_whole_file_vault(_read_closed_vault(path))
        try:
            text = vault.decrypt(normalized).decode("utf-8")
        except UnicodeDecodeError:
            raise PilferError(f"{path} did not decrypt to UTF-8") from None
        except Exception:
            raise PilferError(f"could not decrypt {path} with this vault password") from None
        try:
            root = yaml.compose(text, Loader=_SetLoader)
        except Exception:
            raise PilferError("vault plaintext is not a single valid YAML document") from None
        if not isinstance(root, yaml.MappingNode | None):
            raise PilferError("vault plaintext is not a YAML mapping")
        _, _, node, _ = locate_node(root, keypath)
        if node is None:
            raise PilferError(f"{shown} does not exist")
        if shared_on_path(root, keypath):
            raise PilferError(SHARED_MESSAGE.format(shown=shown))
        return _scalar_text(node, shown)
    except OSError as exc:
        raise PilferError(os_error_detail(exc, path)) from None


def read_inline_value(path: str | os.PathLike, key: str, vault: VaultLib) -> bytes:
    """The decrypted text of one inline `key: !vault |` value, in memory only."""
    path = Path(path)
    keypath = parse_key_path(key)
    try:
        span = inline_span(path, read_unopened(path), keypath)
        try:
            return vault.decrypt(span.ciphertext)
        except Exception:
            raise PilferError(
                f"could not decrypt {shown_path(keypath)} in {path} with this vault password"
            ) from None
    except OSError as exc:
        raise PilferError(os_error_detail(exc, path)) from None
