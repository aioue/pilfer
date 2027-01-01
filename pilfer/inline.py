# Copyright: (c) 2026, Tom Paine <github@aioue.net>
# GNU General Public License v3.0+ (see PILFER_LICENSE.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
"""In-place handling of ansible-vault encrypt_string (!vault) blobs."""

import base64
import bisect
import collections
import functools
import hashlib
import itertools
import json
import re
from dataclasses import dataclass, field

import yaml
from ansible.parsing.vault import VaultLib
from ansible.parsing.vault import b_HEADER as VAULT_MAGIC
from ansible.parsing.yaml.loader import AnsibleLoader

from pilfer.vault_secrets import decrypts, encrypt_like, vault_label

# Marker comment left beside a decrypted value so close can find spans after edits.
# It is a YAML comment: close reads the value itself with the YAML parser.
MARKER_PREFIX = "# pilfer:vault:"
# Inline session metadata format. 2: values are rendered and read back as YAML.
# Close refuses metadata without it: an older pilfer rendered some secrets in a
# form YAML reads differently, and guessing would re-encrypt the wrong value.
INLINE_FORMAT = 2
MARKER_RE = re.compile(re.escape(MARKER_PREFIX.encode("utf-8")) + rb"(?P<id>\d+)[ \t]*(?=\r?\n|\Z)")
_MARKER_TEXT_RE = re.compile(re.escape(MARKER_PREFIX) + r"(?P<id>\d+)[ \t]*(?=\r?\n|\Z)")

_HEX_LINE = re.compile(rb"^[ \t]*[0-9a-fA-F]+\s*$")
# Only plain literal block style for now (!vault |). Other styles are skipped.
# The first class excludes space and tab so it cannot overlap the indent before
# it: with `[ \t]*[^:\n#]` a long whitespace line backtracked quadratically.
_VAULT_TAG_LINE = re.compile(rb"^(?P<prefix>[ \t]*[^ \t:\n#][^:\n]*:\s*)!vault\s*\|\s*\r?\n$")
# The "- " (or "- - ") list indicators in front of a key in a stored line prefix.
_LIST_ITEM_DASH = re.compile(r"^(?:-[ \t]+)+")

UTF8_BOM = b"\xef\xbb\xbf"
VAULT_HEADER_PREFIX = b"$ANSIBLE_VAULT;"
# VAULT_MAGIC (imported above, Ansible's own b_HEADER) is all is_encrypted()
# needs, and VaultLib ignores header field 0 (it is not HMAC'd), so
# `$ANSIBLE_VAULTx;1.1;AES256` is still a vault.
# Every "is this a vault?" test uses the bare magic, so an edited header cannot
# hide a value from the skip count. find_inline_vault_spans stays strict
# (VAULT_HEADER_PREFIX): such a value is then skipped, and rekey refuses it.
# ansible-vault encrypt_string indents the !vault body by ten spaces.
DEFAULT_BODY_INDENT = b"          "


def strip_leading_vault_noise(data: bytes) -> bytes:
    """Remove UTF-8 BOM and leading whitespace so vault magic can be detected."""
    data = data.removeprefix(UTF8_BOM)
    return data.lstrip(b" \t\r\n")


def is_whole_file_vault(data: bytes) -> bool:
    """True if data is (or starts as) an Ansible whole-file vault ciphertext."""
    return strip_leading_vault_noise(data).startswith(VAULT_MAGIC)


def normalize_whole_file_vault(data: bytes) -> bytes:
    """Return ciphertext VaultLib accepts if this is a whole-file vault."""
    stripped = strip_leading_vault_noise(data)
    if stripped.startswith(VAULT_MAGIC):
        return stripped
    return data


@dataclass
class InlineSpan:
    """One inline vault ciphertext region inside a plaintext file."""

    span_id: int
    start: int
    end: int
    encrypted: bytes
    ciphertext: bytes
    line_prefix: bytes
    body_indent: bytes
    vault_id: str | None = None


@dataclass
class RecryptInlineResult:
    content: bytes
    modified_count: int
    removed_vars: list[str] = field(default_factory=list)
    # (var name, YAML type) for changed values that plain YAML would not read
    # as a string. The value is stored as a string anyway: see MarkedValue.
    typed_notes: list[tuple[str, str]] = field(default_factory=list)


class OpenedFileError(ValueError):
    """The opened file cannot be read back as YAML. Messages never quote its text."""


_YAML_CORE_TAG = "tag:yaml.org,2002:"


@dataclass
class MarkedValue:
    """A `key: value  # pilfer:vault:N` pair as the YAML parser reads it.

    value is the scalar's text after quoting and escapes, never a number or
    bool: an inline !vault value is always a string in Ansible, so an edit to
    `port: 5432` is stored as "5432". yaml_type names what plain YAML would
    have read instead (int, bool, float, null, timestamp), so close can say so.
    """

    span_id: int
    key_text: str
    value: bytes
    start: int  # byte offset of the key's line
    end: int  # byte offset just past the value's last line
    key_index: int  # character offset of the key node, for verify_closed
    yaml_type: str | None = None


class InlineCloseRefusal(Exception):
    """Structured inline close failure for formatted CLI output."""


@dataclass
class MarkerMissingSecretPresent(InlineCloseRefusal):
    """Opened marker gone but the secret is still present in the file."""

    var_name: str
    span_id: int


@dataclass
class SecretLineDeleted(InlineCloseRefusal):
    """Opened secret line appears intentionally deleted."""

    var_name: str
    span_id: int


@dataclass
class SecretCopyLeft(InlineCloseRefusal):
    """The marked value would be encrypted, but a plaintext copy stays elsewhere in the file.

    edited is True when the copy is of the new value, False when it is of the
    value as opened. Either way close would publish the copy.
    """

    var_name: str
    span_id: int
    edited: bool


def _line_start(content: bytes, index: int) -> int:
    nl = content.rfind(b"\n", 0, index)
    return 0 if nl < 0 else nl + 1


def _line_end(content: bytes, index: int) -> int:
    nl = content.find(b"\n", index)
    return len(content) if nl < 0 else nl + 1


def var_name_from_prefix(line_prefix: str) -> str:
    """Extract YAML key name from a stored line prefix like '  db_password: '."""
    return line_prefix.rstrip().removesuffix(":").strip()


def normalize_vault_ciphertext(indented_block: bytes) -> bytes:
    """Strip per-line indentation so VaultLib.decrypt accepts the blob."""
    lines = []
    for raw in indented_block.splitlines():
        stripped = raw.lstrip(b" \t")
        if stripped:
            lines.append(stripped)
    return b"\n".join(lines) + b"\n"


def find_inline_vault_spans(content: bytes) -> list[InlineSpan]:
    """Locate `key: !vault |` encrypt_string regions (not whole-file vaults).

    Bare `$ANSIBLE_VAULT;` blobs without a matching key binding (docs, fences,
    unsupported styles) are skipped - never opened into plaintext.
    """
    if is_whole_file_vault(content):
        return []

    spans: list[InlineSpan] = []
    pos = 0
    span_id = 0

    while True:
        header_idx = content.find(VAULT_HEADER_PREFIX, pos)
        if header_idx < 0:
            break

        header_line_start = _line_start(content, header_idx)
        header_line_end = _line_end(content, header_idx)
        header_line = content[header_line_start:header_line_end]
        body_indent_match = re.match(rb"^([ \t]*)", header_line)
        body_indent = body_indent_match.group(1) if body_indent_match else b""

        cursor = header_line_end
        while cursor < len(content):
            next_end = _line_end(content, cursor)
            line = content[cursor:next_end]
            if not line.strip():
                break
            if body_indent and not line.startswith(body_indent):
                break
            if not _HEX_LINE.match(line.rstrip(b"\r\n")):
                break
            cursor = next_end

        vault_body_start = header_line_start
        vault_body_end = cursor

        if header_line_start == 0:
            pos = vault_body_end
            continue

        prev_nl = content.rfind(b"\n", 0, header_line_start - 1)
        prev_line_start = 0 if prev_nl < 0 else prev_nl + 1
        prev_line = content[prev_line_start:header_line_start]
        vault_tag = _VAULT_TAG_LINE.search(prev_line)
        if not vault_tag:
            # No `key: !vault |` binding - do not open (list items, docs, etc.).
            pos = vault_body_end
            continue

        line_prefix = vault_tag.group("prefix")
        region_start = prev_line_start
        encrypted = content[region_start:vault_body_end]
        ciphertext = normalize_vault_ciphertext(content[vault_body_start:vault_body_end])
        if not ciphertext.startswith(VAULT_HEADER_PREFIX):
            # Skip the rest of this line: a later header on it cannot start a
            # block, and header_idx + 1 rescans the line quadratically.
            pos = header_line_end
            continue

        spans.append(
            InlineSpan(
                span_id=span_id,
                start=region_start,
                end=vault_body_end,
                encrypted=encrypted,
                ciphertext=ciphertext,
                line_prefix=line_prefix,
                body_indent=body_indent or DEFAULT_BODY_INDENT,
                vault_id=vault_label(ciphertext),
            )
        )
        span_id += 1
        pos = vault_body_end

    return spans


def may_hold_vault_value(data: bytes) -> bool:
    """A cheap byte test, run before any parse: could data hold a value Ansible reads as a vault?

    "!vault" is the tag (also !vault-encrypted); "__ansible_vault" is Ansible's
    JSON form, as ansible-inventory prints it. Not a plain "vault" substring:
    a tokenizer.json or pytest cache holds the word.
    """
    return b"!vault" in data or b"__ansible_vault" in data


_VAULT_TAGS = frozenset({"!vault", "!vault-encrypted"})


def _json_vault_values(text: str) -> int | None:
    """Count of {"__ansible_vault": "$ANSIBLE_VAULT;..."} values if text is JSON, else None.

    Ansible tries JSON before YAML, and its JSON reader turns that one-key form
    (what ansible-inventory prints) into a vault. pilfer never handles it, so
    every one is skipped. Only an envelope is a vault: "" or "{{ vault_value }}"
    is no value to rekey (the YAML path agrees).
    """
    count = 0

    def hook(obj: dict) -> dict:
        nonlocal count
        value = obj.get("__ansible_vault")
        if isinstance(value, str) and value.startswith(VAULT_MAGIC.decode()):
            count += 1
        return obj

    try:
        json.loads(text, object_hook=hook)
    except (ValueError, RecursionError):
        return None
    return count


def compose_as_ansible(text: str) -> list[yaml.Node] | None:
    """Every YAML document in text, composed by Ansible's own loader. None if it cannot.

    Ansible's loader uses libyaml when it is installed, and libyaml accepts what
    pure-Python PyYAML rejects (a tab after a scalar or tag, a BOM at the start of
    a later line). Nothing is constructed.
    """
    try:
        # compose_all disposes the loader itself, on success and on error.
        roots = list(yaml.compose_all(text, Loader=AnsibleLoader))
    except Exception:
        return None
    return [root for root in roots if root is not None]


def vault_values_pilfer_skips(content: bytes) -> int:
    """How many !vault values Ansible reads in content that find_inline_vault_spans does not.

    pilfer opens only `key: !vault |` blocks; a list item, a `|-` block, a flow
    scalar, a mapping key or a JSON `__ansible_vault` value stays encrypted.
    Open reports them. Rekey refuses, because rotating the password would leave
    them on the old one.

    Nothing is constructed: the YAML is only composed, by Ansible's own loader.
    A vault is a scalar tagged !vault or !vault-encrypted whose text is a vault
    envelope ($ANSIBLE_VAULT;...): a `key: !vault |` with a template or
    placeholder body is no vault to rekey. Each handled span cancels one such
    node with the same ciphertext.

    A file Ansible's loader cannot compose is one Ansible cannot load either, so 0.
    """
    if not may_hold_vault_value(content) or is_whole_file_vault(content):
        return 0
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return 0
    handled = collections.Counter(span.ciphertext for span in find_inline_vault_spans(content))
    return _count_vault_values(text, handled)


def count_vault_values(text: str) -> int:
    """Every value Ansible would load as a vault from this plaintext.

    Envelope !vault / !vault-encrypted scalars and __ansible_vault JSON strings:
    vault_values_pilfer_skips with no handled spans. 0 if it does not compose.
    """
    return _count_vault_values(text, collections.Counter())


def _count_vault_values(text: str, handled: collections.Counter) -> int:
    from_json = _json_vault_values(text)
    if from_json is not None:
        return from_json
    remaining = collections.Counter(
        normalize_vault_ciphertext(node.value.encode("utf-8"))
        for root in compose_as_ansible(text) or ()
        for node in _nodes(root)
        if isinstance(node, yaml.ScalarNode) and node.tag in _VAULT_TAGS
    )
    remaining.subtract(handled)
    return sum(n for c, n in remaining.items() if n > 0 and c.startswith(VAULT_MAGIC))


def yaml_double_quoted(text: str) -> str:
    """A YAML double-quoted scalar that reads back as exactly text.

    json.dumps escapes quotes, backslashes and C0 controls the way YAML does.
    Everything else that is not printable is escaped too: DEL and C1 controls
    fail the YAML reader, and NEL, U+2028 and U+2029 are YAML 1.1 line breaks
    that would fold to a space.
    """
    body = json.dumps(text, ensure_ascii=False)[1:-1]
    escaped = "".join(
        ch
        if ch.isprintable()
        else (f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        for ch in body
    )
    return f'"{escaped}"'


def format_open_value(plaintext: bytes, span: InlineSpan) -> bytes:
    """Render decrypted plaintext as one double-quoted YAML line with a close marker.

    Always quoted, multi-line secrets included (newlines show as \\n). A `|`
    block was tried and lost data: an editor that trims trailing whitespace
    changed a block's content, and one that drops the file's final newline took
    the last newline off a block at the end of the file. Nothing an editor does
    on save changes a quoted line. The rendering must read back as exactly
    plaintext; decrypt_inline_content checks that before anything is written.
    """
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        name = var_name_from_prefix(span.line_prefix.decode("utf-8", errors="replace"))
        raise ValueError(
            f"Inline vault secret {name!r} is not valid UTF-8; "
            "pilfer cannot safely open binary inline secrets"
        ) from exc

    marker = MARKER_PREFIX.encode("utf-8") + str(span.span_id).encode("utf-8")
    quoted = yaml_double_quoted(text).encode("utf-8")
    # The block's own line ending, so a CRLF file stays all CRLF once opened.
    return span.line_prefix + quoted + b"  " + marker + block_newline(span.encrypted)


def splice(content: bytes, replacements: list[tuple[int, int, bytes]]) -> bytes:
    """Replace each (start, end) byte range with its blob. Ranges must not overlap."""
    ordered = sorted(replacements)
    for prev, nxt in itertools.pairwise(ordered):
        if prev[1] > nxt[0]:
            raise ValueError("overlapping vault values; refusing to splice the file")
    for start, end, blob in reversed(ordered):
        content = content[:start] + blob + content[end:]
    return content


def decrypt_inline_content(content: bytes, vault: VaultLib) -> tuple[bytes, list[dict]]:
    """Decrypt all inline vault spans. Returns (new_content, span_records)."""
    spans = find_inline_vault_spans(content)
    if not spans:
        return content, []

    records = []
    plaintexts = []
    for span in spans:
        plaintext = vault.decrypt(span.ciphertext)
        plaintexts.append(plaintext)
        records.append(
            {
                "id": span.span_id,
                "encrypted_b64": base64.b64encode(span.encrypted).decode("ascii"),
                # Ciphertext alone for decrypt (encrypted_b64 is the full !vault YAML block).
                "ciphertext_b64": base64.b64encode(span.ciphertext).decode("ascii"),
                "plain_hash": hashlib.sha256(plaintext).hexdigest(),
                "line_prefix": span.line_prefix.decode("utf-8", errors="surrogateescape"),
                "body_indent": span.body_indent.decode("utf-8", errors="surrogateescape"),
                "vault_id": span.vault_id,
            }
        )

    new_content = splice(
        content,
        [
            (span.start, span.end, format_open_value(plaintext, span))
            for span, plaintext in zip(spans, plaintexts, strict=True)
        ],
    )

    # close reads values back with the YAML parser. Prove now, before any
    # plaintext is written, that it would read every untouched secret exactly.
    try:
        reread = {mv.span_id: mv.value for mv in read_marked_values(new_content)}
    except OpenedFileError as exc:
        raise ValueError(f"cannot open inline secrets in this file: {exc}") from None
    for span, plaintext in zip(spans, plaintexts, strict=True):
        if reread.get(span.span_id) != plaintext:
            name = var_name_from_prefix(span.line_prefix.decode("utf-8", errors="replace"))
            raise ValueError(
                f"inline secret {name!r} would not read back exactly from the opened "
                "file; left encrypted"
            )

    return new_content, records


def _nodes(root: yaml.Node):
    """Every node under root, once each (an alias reuses a node already walked)."""
    stack, seen = [root], set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                stack.extend((key, value))
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)


def block_newline(block: bytes) -> bytes:
    """The line ending a block uses: CRLF if it holds one, else LF."""
    return b"\r\n" if b"\r\n" in block else b"\n"


def compose(content: bytes, *, ansible_fallback: bool = False) -> tuple[str, list[yaml.Node]]:
    """Parse every YAML document in content.

    Raises OpenedFileError, whose message never quotes the file: YAML errors
    normally quote the offending line, and in an opened file that is a secret.
    Tags such as !vault and !unsafe stay on the nodes; nothing is constructed.

    Ansible loads with libyaml where PyYAML refuses (`port: 80<TAB># http`). On
    a PyYAML parse error that Ansible's loader does not share: with
    ansible_fallback, return Ansible's documents (read-only key listing only:
    mark indexes differ between libyaml builds, so nothing that slices bytes by
    marks may use it); without, refuse with a message that says so.
    """
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        raise OpenedFileError("file is not UTF-8") from None
    try:
        documents = [root for root in yaml.compose_all(text, Loader=yaml.SafeLoader) if root]
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        where = f" (line {mark.line + 1})" if mark is not None else ""
        ansible_documents = compose_as_ansible(text)
        if ansible_documents is not None:
            if ansible_fallback:
                return text, ansible_documents
            raise OpenedFileError(
                f"file does not parse with pilfer's YAML parser{where}, though Ansible reads it "
                "(often a tab where YAML wants a space); replace the tab with spaces"
            ) from None
        raise OpenedFileError(f"file does not parse as YAML{where}") from None
    except RecursionError:
        # Before the generic clause: a deep nest is not a syntax error.
        raise OpenedFileError("file is nested too deeply") from None
    except Exception:
        raise OpenedFileError("file does not parse as YAML") from None
    return text, documents


def read_marked_values(content: bytes) -> list[MarkedValue]:
    """Read every `key: value  # pilfer:vault:N` the way Ansible's YAML parser would.

    The marker is a comment: on the value's last line for a quoted or plain
    scalar, on the header line for a `|` or `>` block. The value is the
    scalar's YAML value, so quoting style and escapes mean what they mean to
    Ansible. The region runs from the start of the key's line to the end of the
    value. For a `|` or `>` block that is the last line YAML counts as content:
    trailing lines of spaces are padding and stay in the file, unless the block
    keeps them (`|+`), when they are part of the value.

    Raises OpenedFileError (see compose).
    """
    if not MARKER_RE.search(content):
        return []
    text, documents = compose(content)

    line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]

    def line_of(index: int) -> int:
        return bisect.bisect_right(line_starts, index) - 1

    def line_end(index: int) -> int:
        nl = text.find("\n", index)
        return len(text) if nl < 0 else nl + 1

    pairs = [
        pair
        for root in documents
        for node in _nodes(root)
        if isinstance(node, yaml.MappingNode)
        for pair in node.value
    ]
    found = []
    for match in _MARKER_TEXT_RE.finditer(text):
        marker_line = line_of(match.start())
        owner = None
        for key, value in pairs:
            if not isinstance(value, yaml.ScalarNode):
                continue
            # A block scalar's marker sits on the key's line, any other
            # scalar's on the line the value ends on.
            if value.style in ("|", ">"):
                hit = (
                    line_of(key.start_mark.index) == marker_line
                    and match.start() > value.start_mark.index
                )
            else:
                hit = (
                    line_of(value.end_mark.index) == marker_line
                    and match.start() >= value.end_mark.index
                )
            if hit:
                owner = (key, value)
                break
        if owner is None:
            raise OpenedFileError(
                f"marker pilfer:vault:{match.group('id')} on line {marker_line + 1} is not "
                "after a single `key: value`"
            )
        key, value = owner
        start = line_starts[line_of(key.start_mark.index)]
        if value.style in ("|", ">"):
            end = block_scalar_end(text, value.start_mark.index, value.end_mark.index, line_end)
        else:
            end = line_end(match.start())
        resolved = value.tag.removeprefix(_YAML_CORE_TAG)
        found.append(
            MarkedValue(
                span_id=int(match.group("id")),
                key_text=text[key.start_mark.index : key.end_mark.index],
                value=value.value.encode("utf-8"),
                start=len(text[:start].encode("utf-8")),
                end=len(text[:end].encode("utf-8")),
                key_index=key.start_mark.index,
                yaml_type=None if resolved in ("str", value.tag) else resolved,
            )
        )
    return found


_BLOCK_HEADER_RE = re.compile(r"[|>](?P<indicators>[1-9+-]{0,2})")


def block_scalar_end(text: str, start: int, end: int, line_end) -> int:
    """Where a `|` or `>` block's own text ends; start and end are its node's marks.

    PyYAML's end mark runs past every trailing blank line. With keep chomping
    (`|+`) those lines are the value's final newlines. Otherwise a trailing line
    of spaces only is padding. Anything else, a tab or U+00A0 included, is
    content: str.rstrip() treated those as padding and left a tab-only line
    behind the new !vault, which made the closed file invalid YAML.
    """
    header = _BLOCK_HEADER_RE.search(text, start)
    if header and "+" in header.group("indicators"):
        return end
    span_text = text[start:end]
    last = start + len(span_text.rstrip(" \r\n"))
    return line_end(last - 1)


def canonical_node(node: yaml.Node, secret_keys: set[int], vault: VaultLib, active: set[int]):
    """A comparable form of a composed YAML node for verify_closed.

    Scalars are (tag, text). A !vault scalar, and the value of a key whose node
    starts at an offset in secret_keys, is ("secret", plaintext bytes).
    """
    if id(node) in active:
        raise OpenedFileError("file contains a recursive YAML alias")
    if isinstance(node, yaml.ScalarNode):
        if node.tag == "!vault":
            ciphertext = normalize_vault_ciphertext(node.value.encode("utf-8"))
            try:
                return ("secret", vault.decrypt(ciphertext))
            except Exception:
                return ("!vault", ciphertext)
        return (node.tag, node.value)
    active.add(id(node))
    try:
        if isinstance(node, yaml.SequenceNode):
            return [canonical_node(item, secret_keys, vault, active) for item in node.value]
        return [
            (
                canonical_node(key, secret_keys, vault, active),
                ("secret", value.value.encode("utf-8"))
                if key.start_mark.index in secret_keys and isinstance(value, yaml.ScalarNode)
                else canonical_node(value, secret_keys, vault, active),
            )
            for key, value in node.value
        ]
    finally:
        active.discard(id(node))


def verify_closed(edited: bytes, closed: bytes, marked: list[MarkedValue], vault: VaultLib) -> None:
    """Refuse a close whose output does not read back as the edited file.

    The closed file must parse, every opened value must be a !vault that
    decrypts to what the edited file says, and every other key and value must
    be unchanged. This checks the result rather than each step that produced
    it, so a splice that goes wrong in a case nobody thought of is refused
    instead of written. Comments are not compared: YAML does not keep them.
    """
    _edited_text, edited_docs = compose(edited)
    try:
        _closed_text, closed_docs = compose(closed)
    except OpenedFileError:
        raise ValueError("re-encrypted file would not parse as YAML; nothing written") from None
    secret_keys = {m.key_index for m in marked}
    want = [canonical_node(doc, secret_keys, vault, set()) for doc in edited_docs]
    got = [canonical_node(doc, set(), vault, set()) for doc in closed_docs]
    if want != got:
        raise ValueError(
            "re-encrypted file would not read back as the edited file; nothing written"
        )


def format_encrypted_block(
    encrypted_ciphertext: bytes,
    line_prefix: bytes,
    body_indent: bytes,
    newline: bytes = b"\n",
) -> bytes:
    """Format VaultLib.encrypt output as a !vault | block (encrypt_string style).

    newline is the file's line ending (b"\r\n" when the block it replaces used
    it), so a CRLF file does not gain bare LF lines.
    """
    indent = body_indent or DEFAULT_BODY_INDENT
    lines = encrypted_ciphertext.strip().splitlines()
    body = b"".join(indent + line + newline for line in lines)
    return line_prefix + b"!vault |" + newline + body


def _yaml_key_present(content: bytes, var_name: str) -> bool:
    """True if a YAML key `var_name:` still exists in content."""
    return _yaml_key_count(content, var_name) > 0


def _yaml_key_count(content: bytes, var_name: str) -> int:
    """How many YAML keys `var_name:` content holds, at any depth (by name only)."""
    pattern = re.compile(
        rb"^[ \t]*" + re.escape(var_name.encode("utf-8")) + rb"\s*:",
        re.MULTILINE,
    )
    return len(pattern.findall(content))


def _hash_text_matches(text: str, plain_hash: str) -> bool:
    """Match plain_hash allowing trailing-newline variance between forms."""
    candidates = {text, text + "\n"}
    stripped = text.rstrip("\r\n")
    candidates.add(stripped)
    candidates.add(stripped + "\n")
    for candidate in candidates:
        if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == plain_hash:
            return True
    return False


def _hash_variants(text: str) -> set[str]:
    """The sha256 hex digests _hash_text_matches accepts for text."""
    stripped = text.rstrip("\r\n")
    return {
        hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        for candidate in (text, text + "\n", stripped, stripped + "\n")
    }


# Close checks every opened value against the same file: parse and hash its
# scalars once per file content, not once per value.
@functools.lru_cache(maxsize=4)
def _scalar_hash_counts(content: bytes) -> collections.Counter:
    _text, documents = compose(content)
    counts: collections.Counter = collections.Counter()
    for root in documents:
        for node in _nodes(root):
            if isinstance(node, yaml.ScalarNode):
                counts.update(_hash_variants(node.value))
    return counts


def _secret_scalar_count(content: bytes, plain_hash: str) -> int:
    """How many scalars in the file, keys or values, in any style, are the secret.

    The YAML parser reads it however it was re-quoted, escaped, or moved: under
    another key, into a list, into a block. Comments are not scalars;
    _plaintext_count covers those. A file that does not parse raises
    OpenedFileError: close cannot tell whether the secret is gone, so it stops.
    """
    return _scalar_hash_counts(content)[plain_hash]


def _baseline_scalar_count(baseline: bytes | None, plain_hash: str) -> int:
    """_secret_scalar_count of the file as it was before open; 0 when unknown.

    0 is the fail-closed answer: every copy then counts as new.
    """
    if baseline is None:
        return 0
    try:
        return _secret_scalar_count(baseline, plain_hash)
    except OpenedFileError:
        return 0


def _yaml_key_has_vault_value(content: bytes, var_name: str) -> bool:
    """True if `var_name:` is present and its value starts with !vault."""
    pattern = re.compile(
        rb"^[ \t]*" + re.escape(var_name.encode("utf-8")) + rb"\s*:\s*!vault\b",
        re.MULTILINE,
    )
    return pattern.search(content) is not None


# A secret shorter than this many bytes is counted only where it stands as a
# whole token, so a PIN of 80 is not found inside port 8080 and close does not
# refuse for ever. A longer one is counted anywhere, even inside a word: a copy
# pasted next to other text must still be found.
SHORT_SECRET_BYTES = 8
_WORD_BYTE = re.compile(rb"[A-Za-z0-9_]")


@functools.lru_cache(maxsize=4)
def _without_ciphertext(content: bytes) -> bytes:
    """content with the hex body of each `key: !vault |` value cut out.

    Ciphertext is long runs of hex, which a hex secret could match by chance.
    The `key: !vault |` line itself stays: a comment on it is still read.
    """
    cuts = []
    for span in find_inline_vault_spans(content):
        body_start = span.start + span.encrypted.find(b"\n") + 1
        if 0 < body_start <= span.end:
            cuts.append((body_start, span.end, b""))
    return splice(content, cuts)


def _plaintext_count(content: bytes, plaintext: bytes) -> int:
    """How many times the secret appears in content as raw bytes, comments included.

    One trailing newline is ignored, as the parser drops it from a quoted value.
    See SHORT_SECRET_BYTES for the whole-token rule.
    """
    secret = plaintext.rstrip(b"\r\n")
    if not secret:
        return 0
    if len(secret) >= SHORT_SECRET_BYTES:
        return content.count(secret)
    before = rb"(?<![A-Za-z0-9_])" if _WORD_BYTE.fullmatch(secret[:1]) else b""
    after = rb"(?![A-Za-z0-9_])" if _WORD_BYTE.fullmatch(secret[-1:]) else b""
    return len(re.findall(before + re.escape(secret) + after, content))


def plaintext_copies_added(content: bytes, plaintext: bytes, baseline: bytes | None) -> bool:
    """True if content holds more raw copies of the secret than the file did before open.

    baseline is the file as open found it (its .vault backup). A copy that was
    already in plaintext before open is not pilfer's to refuse; without a
    baseline every copy counts. Ciphertext bodies are left out of both counts.
    """
    before = _plaintext_count(_without_ciphertext(baseline), plaintext) if baseline else 0
    return _plaintext_count(_without_ciphertext(content), plaintext) > before


def _original_plaintext_from_record(record: dict, vault: VaultLib) -> bytes | None:
    """Recover the opened plaintext from session meta, or None if it no longer decrypts."""
    try:
        return vault.decrypt(base64.b64decode(record["ciphertext_b64"]))
    except Exception:
        return None


def _secret_still_present(
    content: bytes, plain_hash: str, plaintext: bytes, baseline: bytes | None
) -> bool:
    """True if the file holds a copy of the secret that it did not hold before open:
    as raw bytes anywhere (comments included), or as any YAML scalar however it
    was re-quoted or moved.
    """
    return plaintext_copies_added(content, plaintext, baseline) or _secret_scalar_count(
        content, plain_hash
    ) > _baseline_scalar_count(baseline, plain_hash)


def _key_has_decryptable_vault(content: bytes, var_name: str, vault: VaultLib) -> bool:
    """True if var_name has a !vault span that decrypts with the session vault."""
    for span in find_inline_vault_spans(content):
        try:
            prefix = span.line_prefix.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if var_name_from_prefix(prefix) != var_name:
            continue
        return decrypts(vault, span.ciphertext)
    return False


def intentional_removal_candidate_names(content: bytes, span_records: list[dict]) -> list[str]:
    """Opened var names whose YAML keys are gone (candidate intentional removals)."""
    names = []
    for record in span_records:
        name = var_name_from_prefix(record["line_prefix"])
        if not _yaml_key_present(content, name):
            names.append(name)
    return names


def unsafe_missing_marker_names(
    content: bytes, span_records: list[dict], vault: VaultLib, baseline: bytes | None = None
) -> list[str]:
    """Opened vars unsafe to treat as already-closed / intentionally removed.

    Includes plaintext copies the file did not hold before open (baseline, its
    .vault backup) anywhere in the file, structured scalar matches, keys that
    remain without a decryptable !vault value, and garbage !vault placeholders
    that do not decrypt.
    """
    unsafe = []
    for record in span_records:
        name = var_name_from_prefix(record["line_prefix"])
        plaintext = _original_plaintext_from_record(record, vault)
        if plaintext is None:
            # Corrupt/undecryptable session meta - refuse fail-open removal.
            unsafe.append(name)
            continue
        if _secret_still_present(content, record["plain_hash"], plaintext, baseline):
            unsafe.append(name)
            continue
        if _yaml_key_present(content, name):
            if not _yaml_key_has_vault_value(content, name):
                unsafe.append(name)
                continue
            if not _key_has_decryptable_vault(content, name, vault):
                unsafe.append(name)
    return unsafe


def recrypt_inline_content(
    content: bytes,
    span_records: list[dict],
    vault: VaultLib,
    confirm_delete: bool = False,
    baseline: bytes | None = None,
) -> RecryptInlineResult:
    """Re-encrypt marked inline values.

    Missing markers whose YAML key was also deleted are treated as intentional
    deletes only when confirm_delete is True and the secret value is gone too.
    Missing markers whose key remains, or whose plaintext still appears under
    another key, are errors.

    The re-encrypted file must hold no plaintext copy of any opened or edited
    value that the file did not hold before open (baseline, the .vault backup):
    a copy in a comment would otherwise be published (SecretCopyLeft).
    """
    records = {int(r["id"]): r for r in span_records}
    if len(records) != len(span_records):
        raise ValueError("Duplicate value ids in session metadata")

    modified = 0
    replacements = []
    typed_notes = []
    seen_ids: set[int] = set()
    all_marked = read_marked_values(content)
    # (name, span id, value, sha256, edited) for each value that must not stay
    # in plaintext once the marked values are encrypted.
    must_be_gone: list[tuple[str, int, bytes, str, bool]] = []

    for marked in all_marked:
        span_id = marked.span_id
        if span_id not in records:
            raise ValueError(f"Unknown pilfer vault marker id {span_id}")
        if span_id in seen_ids:
            raise ValueError(
                f"Duplicate pilfer vault marker id {span_id}. "
                "Each opened secret must keep exactly one # pilfer:vault:N comment."
            )
        seen_ids.add(span_id)
        record = records[span_id]

        stored_name = var_name_from_prefix(record["line_prefix"])
        # A list item's prefix is "- key: "; the YAML key is just "key". Strip
        # only a dash followed by whitespace: "-foo" is itself a legal key, and
        # stripping its dash made close refuse it forever.
        if marked.key_text != _LIST_ITEM_DASH.sub("", stored_name):
            raise ValueError(
                f"Marker # pilfer:vault:{span_id} is on key {marked.key_text!r} "
                f"but was opened as {stored_name!r}. Move the marker back to "
                f"{stored_name!r} (or restore the line) before close."
            )

        plaintext = marked.value
        plain_hash = hashlib.sha256(plaintext).hexdigest()
        if not plaintext and plain_hash != record["plain_hash"]:
            # An emptied value is more likely a slip than a new secret.
            raise ValueError(
                f"{stored_name} is empty. Put a value back, or delete the whole line "
                "and close with --confirm-delete."
            )
        original_encrypted = base64.b64decode(record["encrypted_b64"])

        # Open proved the parser reads the untouched rendering as exactly the
        # secret, so a hash match means the user did not change it: put the
        # original ciphertext back rather than a new one.
        opened = _original_plaintext_from_record(record, vault)
        if opened is None:
            # Without the opened value, a copy of it left in a comment cannot be found.
            raise ValueError(
                f"The session ciphertext for {stored_name!r} could not be decrypted, so close "
                "cannot check that no copy of it is left in plaintext. Restore the .vault "
                "backups or use the password that opened the file."
            )
        must_be_gone.append((stored_name, span_id, opened, record["plain_hash"], False))
        if plain_hash == record["plain_hash"]:
            replacements.append((marked.start, marked.end, original_encrypted))
        else:
            must_be_gone.append((stored_name, span_id, plaintext, plain_hash, True))
            # The secret and label of the ciphertext this value was opened from.
            new_cipher = encrypt_like(vault, plaintext, base64.b64decode(record["ciphertext_b64"]))
            line_prefix = record["line_prefix"].encode("utf-8")
            body_indent = record["body_indent"].encode("utf-8")
            replacements.append(
                (
                    marked.start,
                    marked.end,
                    format_encrypted_block(
                        new_cipher,
                        line_prefix,
                        body_indent,
                        block_newline(original_encrypted),
                    ),
                )
            )
            modified += 1
            if marked.yaml_type:
                typed_notes.append((stored_name, marked.yaml_type))

    # Every marked value encrypted: what is left in plaintext is what close
    # would publish.
    new_content = splice(content, replacements)
    missing = set(records) - seen_ids
    # Keys of one name under different parents: a deleted one is not "still
    # there" just because a surviving marker's key shares its name.
    kept = collections.Counter(var_name_from_prefix(records[i]["line_prefix"]) for i in seen_ids)
    removed_vars: list[str] = []
    for span_id in sorted(missing):
        record = records[span_id]
        name = var_name_from_prefix(record["line_prefix"])
        if _yaml_key_count(content, name) > kept[name]:
            raise MarkerMissingSecretPresent(name, span_id)
        plaintext = _original_plaintext_from_record(record, vault)
        if plaintext is None:
            raise ValueError(
                f"Missing # pilfer:vault:{span_id} marker for {name!r}, and the "
                "session ciphertext for that value could not be decrypted. Refuse "
                "to treat as intentional removal; restore meta/backups or the "
                "marker before close."
            )
        if _secret_still_present(new_content, record["plain_hash"], plaintext, baseline):
            raise MarkerMissingSecretPresent(name, span_id)
        if not confirm_delete:
            raise SecretLineDeleted(name, span_id)
        removed_vars.append(name)

    for name, span_id, value, value_hash, edited in must_be_gone:
        if _secret_still_present(new_content, value_hash, value, baseline):
            raise SecretCopyLeft(name, span_id, edited)

    verify_closed(content, new_content, all_marked, vault)
    return RecryptInlineResult(
        content=new_content,
        modified_count=modified + len(removed_vars),
        removed_vars=removed_vars,
        typed_notes=typed_notes,
    )
