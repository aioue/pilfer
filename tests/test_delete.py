"""pilfer delete: one key goes, every other byte that matters stays, no value is printed."""

import contextlib
import io
import json
import os
import stat
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from test_find_keys import INLINE_SECRET, NESTED, SECRETS, FindKeysBase
from test_vault_set import PASSWORD, _vault

from pilfer.cli import main
from pilfer.errors import PilferError
from pilfer.inline import compose
from pilfer.key_paths import parse_key_path, render_key_path, walk_keys
from pilfer.vault_delete import delete_key
from pilfer.vault_set import set_keys

PEM = "-----BEGIN KEY-----\nabc\n\ndef\n-----END KEY-----\n"

# Block mappings in the shapes people write, without anchors or flow mappings.
DOCUMENTS = (
    NESTED,
    "a: 1\n",
    "a: 1",  # no newline at the end of the file
    "---\na: 1\nb: two\n...\n",
    "a:\nb: ~\nc: ''\n",
    "a: |\n  one\n\n  two\n\nb: >-\n  folded\n  text\n\n# about c\nc: 3\n",
    "a: 'multi\n  line'\nb: plain\n  continued  # note\nc: 3\n",
    "- skipped\n",
    "top:\n- x: 1\n  y: 2\n- x: 3\n  # about y\n  y: 4\n- z: 5\n",
    "top:\n  - - a: 1\n      b: 2\n  -\n    c: 3\n",
    "a:  # note on a\n  # about b\n  b: 1  # note on b\n  # after b\nc: 2\n",
    "a:\n  b:\n    c:\n      d: 1\n",
    "'odd key': 1\n\"b.c\": 2\nyes: 3\n7: 4\n",
    "a: !unsafe '{{ x }}'\nb: !custom 2\nlist: [1, 2]\nc: 3\n",
    "ünï: ☃\n😀: x\nc: y\n",
)


class _Loader(yaml.SafeLoader):
    """An independent reader: constructs values, where delete compares composed nodes."""


_Loader.add_multi_constructor("!", lambda loader, suffix, node: (suffix, node.value))


def _load(text: str):
    return yaml.load(text, Loader=_Loader)


def _remove(data, path):
    for segment in path[:-1]:
        data = data[segment]
    # YAML reads the names yes and 7 as True and 7; find the loaded key by its text.
    name = {"yes": True, "7": 7}.get(path[-1], path[-1])
    del data[name]


class DeleteBase(FindKeysBase):
    def _text(self, path: Path | None = None) -> str:
        return _vault().decrypt((path or self.vault).read_bytes()).decode("utf-8")

    def _delete(self, *args: str):
        return self._main("delete", "-p", str(self.password), *args)

    def _cut(self, text: str, key: str) -> str:
        vault = self._encrypt(text)
        delete_key(vault, key, str(self.password))
        return self._text(vault)

    def _refused(self, text: str, key: str, message: str) -> None:
        vault = self._encrypt(text)
        before = vault.read_bytes()
        with self.assertRaises(PilferError) as caught:
            delete_key(vault, key, str(self.password))
        self.assertIn(message, str(caught.exception))
        self.assertEqual(vault.read_bytes(), before)


class TestDeleteText(DeleteBase):
    def test_only_the_keys_lines_go(self) -> None:
        for key, line in (
            ("aws.prod.secret_key", f"    secret_key: {SECRETS[0]}  # prod note\n"),
            ("users[0].password", f"    password: {SECRETS[1]}\n"),
            ("tail", "tail: done\n"),
        ):
            with self.subTest(key=key):
                self.assertEqual(self._cut(NESTED, key), NESTED.replace(line, ""))

    def test_first_key_of_a_list_item_keeps_the_dash(self) -> None:
        self.assertEqual(
            self._cut(NESTED, "users[1].name"),
            NESTED.replace("  - name: bob\n    password", "  - password"),
        )
        self.assertEqual(
            self._cut("l:\n- a: 1\n  # note\n  b: 2\n", "l[0].a"), "l:\n- # note\n  b: 2\n"
        )

    def test_block_scalar_goes_whole(self) -> None:
        body = "".join(f"  {line}\n" if line else "\n" for line in PEM.splitlines())
        self.assertEqual(self._cut(f"a: 1\npem: |\n{body}b: 2\n", "pem"), "a: 1\nb: 2\n")

    def test_last_key_leaves_an_empty_mapping(self) -> None:
        for text, key, expected in (
            ("aws:\n  token: x\nb: 1\n", "aws.token", "aws: {}\nb: 1\n"),
            ("aws:  # n\n  # c\n  token: x\n", "aws.token", "aws: {}  # n\n  # c\n"),
            ("a: 1\n", "a", "{}\n"),
            ("a: 1", "a", "{}"),
            ("l:\n- a: 1\n- b: 2\n", "l[0].a", "l:\n- {}\n- b: 2\n"),
            ("aws: &x\n  token: x\n", "aws.token", "aws: &x\n  {}\n"),
            ("aws:\r\n  token: x\r\nb: 1\r\n", "aws.token", "aws: {}\r\nb: 1\r\n"),
        ):
            with self.subTest(text=text):
                self.assertEqual(self._cut(text, key), expected)

    def test_crlf_is_kept(self) -> None:
        self.assertEqual(self._cut("a: 1\r\nb: 2\r\nc: 3\r\n", "b"), "a: 1\r\nc: 3\r\n")

    def test_every_key_of_every_document(self) -> None:
        """Delete each single value in turn; an independent load sees only that key gone."""
        deleted = 0
        for text in DOCUMENTS:
            _, documents = compose(text.encode("utf-8"))
            if not isinstance(documents[0], yaml.MappingNode):
                continue
            for found in walk_keys(documents[0]):
                if not isinstance(found.value_node, yaml.ScalarNode):
                    continue
                key = render_key_path(found.path)
                with self.subTest(text=text, key=key):
                    expected = _load(text)
                    _remove(expected, found.path)
                    self.assertEqual(_load(self._cut(text, key)), expected)
                    deleted += 1
        self.assertGreater(deleted, 35)

    def test_delete_all_then_set_again(self) -> None:
        """`{}` is not a dead end: set adds keys where delete left it."""
        for text, key in (
            ("a: 1\n", "a"),
            ("aws:\n  token: x\nb: 1\n", "aws.token"),
            ("aws:  # note\n  token: x\n", "aws.token"),
            ("aws: &x\n  token: x\n", "aws.token"),
            ("l:\n- a: 1\n- b: 2\n", "l[0].a"),
            ("o:\n  l:\n    - a: 1\n", "o.l[0].a"),
            ("aws:\r\n  token: x\r\nb: 1\r\n", "aws.token"),
            ("\ufeffa: 1\n", "a"),
        ):
            with self.subTest(text=text):
                vault = self._encrypt(text)
                expected = _load(text)
                delete_key(vault, key, str(self.password))
                set_keys(vault, {key: "new"}, str(self.password))
                after = self._text(vault)
                self.assertNotIn("{}", after)
                self.assertEqual(after.count("\r\n"), after.count("\n") if "\r\n" in text else 0)
                parent = expected
                *parents, last = parse_key_path(key)
                for segment in parents:
                    parent = parent[segment]
                parent[last] = "new"
                self.assertEqual(_load(after), expected)
        vault = self._encrypt("{}\n")
        set_keys(vault, {"a.b": "1", "c": "2"}, str(self.password))
        self.assertEqual(_load(self._text(vault)), {"a": {"b": "1"}, "c": "2"})

    def test_set_into_empty_braces_keeps_the_layout(self) -> None:
        for text, key, after in (
            ("aws: {}\n", "aws.token", 'aws:\n  token: "new"\n'),
            ("l:\n- {}\n", "l[0].a", 'l:\n-\n  a: "new"\n'),
            ("a:\n  {}  # note\n", "a.b", 'a:\n  # note\n  b: "new"\n'),
            ("\ufeff{}\n", "a", '\ufeffa: "new"\n'),
            ("\ufeff{}  # note\n", "a", '\ufeff# note\na: "new"\n'),
        ):
            with self.subTest(text=text):
                vault = self._encrypt(text)
                set_keys(vault, {key: "new"}, str(self.password))
                self.assertEqual(self._text(vault), after)

    def test_set_refuses_flow_mappings_it_cannot_add_to(self) -> None:
        for text, key in (
            # No room for block keys on these lines.
            ("--- {}\n", "a"),
            ("&x {}\n", "a"),
            ("!!map {}\n", "a"),
            ("{b: 1}\n", "a"),
            ("a: {b: {}}\n", "a.b.c"),
            ("a: [{}]\n", "a[0].b"),
            ("a: {b: 1}\n", "a.c"),
        ):
            with self.subTest(text=text):
                vault = self._encrypt(text)
                before = vault.read_bytes()
                with self.assertRaisesRegex(PilferError, "it is a flow mapping"):
                    set_keys(vault, {key: "new"}, str(self.password))
                self.assertEqual(vault.read_bytes(), before)

    def test_refusals_change_nothing(self) -> None:
        for text, key, message in (
            (NESTED, "aws", "a mapping, not a single value"),
            (NESTED, "users", "a list, not a single value"),
            ("aws: {}\n", "aws", "is an empty mapping"),
            (NESTED, "users[0]", "renumber"),
            (NESTED, "users[7].name", "out of range"),
            (NESTED, "nope", "does not exist"),
            (NESTED, "tail.x", "not a mapping"),
            ("a: {b: 1, c: 2}\n", "a.b", "flow mapping"),
            ("a: 1\na: 2\n", "a", "appears 2 times"),
            ("a: &x 1\nb: *x\n", "a", "anchor"),
            ("a: &x 1\nb: *x\n", "b", "anchor"),
            ("d: &d\n  t: 1\n  u: 2\np:\n  <<: *d\n  t: 3\n", "d.t", "anchor"),
            # Deleting the override would bring the merged value back.
            ("d: &d\n  t: 1\np:\n  <<: *d\n  t: 3\n", "p.t", "<< merge"),
            # The comment left behind would become text of the block scalar above.
            ("a: |\n  x\nb: 1\n  # swallowed\nc: 2\n", "b", "would not read back unchanged"),
            ("? a\n: 1\nb: 2\n", "a", "would not read back unchanged"),
            ("- a: 1\n", "a", "not a YAML mapping"),
            ("a: [1\n", "a", "not a single valid YAML document"),
        ):
            with self.subTest(text=text, key=key):
                self._refused(text, key, message)

    def test_comment_count_skips_a_block_scalars_text(self) -> None:
        for text, count in (
            ("# one\n# two\nk: 1\nz: 1\n", 2),
            ("# one\n\nk: 1\nz: 1\n", 0),
            ("a: |\n  # text\nk: 1\n", 0),
            ("a: |\n  # text\n# real\nk: 1\n", 1),
            ("a: 1  # its own\nk: 1\n", 0),
            ("\ufeff# one\nk: 1\nz: 1\n", 1),
        ):
            with self.subTest(text=text):
                self.assertEqual(delete_key(self._encrypt(text), "k", str(self.password)), count)

    def test_comment_count_in_nested_mappings_and_lists(self) -> None:
        for text, key, count in (
            ("a:\n  # one\n  # two\n  k: 1\n  z: 1\n", "a.k", 2),
            # The first key of a list item shares its line with the dash.
            ("l:\n  # one\n  - k: 1\n    z: 1\n", "l[0].k", 1),
            ("l:\n  # one\n  - k: 1\n", "l[0].k", 1),
            ("l:\n  - a: 1\n  # one\n  - k: 1\n    z: 1\n", "l[1].k", 1),
            ("l:\n  - |\n    # text\n  - k: 1\n    z: 1\n", "l[1].k", 0),
            ("l:\n- - |\n    # text\n- - k: 1\n    z: 1\n", "l[1][0].k", 0),
            ("l:\n  - a: 1  # its own\n  - k: 1\n    z: 1\n", "l[1].k", 0),
        ):
            with self.subTest(text=text):
                self.assertEqual(delete_key(self._encrypt(text), key, str(self.password)), count)

    def test_a_key_that_cannot_be_read_is_refused_without_quoting_it(self) -> None:
        """PyYAML's own error quotes the key's line, which holds the value."""
        for text, key in (
            ("!custom k: hunter2\nz: 1\n", "k"),
            ("!vault k: hunter2\nz: 1\n", "k"),
            ("!ref a: {x: hunter2}\nz: 1\n", "a.x"),
            ("!ref a:\n  k: hunter2\n  z: 1\n", "a.k"),
            ("2023-02-30: hunter2\nz: 1\n", "['2023-02-30']"),
        ):
            with self.subTest(text=text):
                vault = self._encrypt(text)
                before = vault.read_bytes()
                for extra in ((), ("--json",), ("--dry-run",)):
                    code, out, err = self._delete("--file", str(vault), *extra, key)
                    self.assertEqual(code, 1)
                    self.assertIn("is a key pilfer cannot read", out + err)
                    self.assertNotIn("hunter2", out + err)
                self.assertEqual(vault.read_bytes(), before)


class TestDeleteCommand(DeleteBase):
    def test_deletes_and_keeps_label_and_mode(self) -> None:
        from ansible.parsing.vault import VaultLib, VaultSecret

        secret = VaultSecret(PASSWORD.encode())
        self.vault.write_bytes(
            VaultLib([]).encrypt(NESTED.encode(), secret=secret, vault_id="prod")
        )
        os.chmod(self.vault, 0o640)
        code, out, err = self._delete("aws.prod.secret_key")
        self.assertEqual((code, out, err), (0, "deleted aws.prod.secret_key in secrets.yml\n", ""))
        self.assertTrue(self.vault.read_bytes().startswith(b"$ANSIBLE_VAULT;1.2;AES256;prod\n"))
        self.assertEqual(stat.S_IMODE(self.vault.stat().st_mode), 0o640)
        self.assertEqual(self._plain()["aws"], {"prod": {"region": "eu-west-1"}})
        self.assertEqual(self._delete("aws.prod.secret_key")[0], 5)

    def test_dry_run_writes_nothing_and_reads_no_stdin(self) -> None:
        with self._no_value_read():
            code, out, err = self._delete("--dry-run", "tail")
            self.assertEqual((code, out, err), (0, "would delete tail in secrets.yml\n", ""))
            self.assertEqual(self._delete("--dry-run", "aws")[0], 1)
        self.assertEqual(self.vault.read_bytes(), self.before)

    @unittest.skipIf(os.geteuid() == 0, "root can write a read-only directory")
    def test_dry_run_reports_a_read_only_directory(self) -> None:
        folder = self.directory / "ro"
        folder.mkdir()
        self._encrypt("only: 1\n", "ro/v.yml")
        os.chmod(folder, 0o500)
        try:
            self.assertEqual(self._delete("--dry-run", "only")[0], 1)
        finally:
            os.chmod(folder, 0o700)  # before tearDown removes the tree

    def test_json(self) -> None:
        self._encrypt("# secret-comment\nk: 1\nz: 2\n", "other.yml")
        code, out, _ = self._delete("--json", "k")
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out),
            {
                "file": "other.yml",
                "key": "k",
                "action": "deleted",
                "dry_run": False,
                "comment_lines_above": 1,
            },
        )
        code, out, _ = self._delete("--json", "nope")
        self.assertEqual((code, json.loads(out)["code"]), (5, "key_not_found"))

    def test_comment_above_is_counted_not_printed(self) -> None:
        vault = self._encrypt("# old value was hunter2\nk: 1\nz: 2\n", "other.yml")
        code, out, err = self._delete("k")
        self.assertEqual(code, 0)
        self.assertIn("1 comment line directly above", out)
        self.assertNotIn("hunter2", out + err)
        self.assertIn("hunter2", self._text(vault))

    def test_lookup_refusals_word_their_advice_for_delete(self) -> None:
        code, _, err = self._delete("nope")
        self.assertEqual(code, 5)
        self.assertNotIn("pilfer set", err)
        other = self._encrypt("tail: other\n", "other.yml")
        self.assertEqual(self._delete("tail")[0], 6)
        other.write_bytes(_vault("another-password").encrypt(b"x: 1\n"))
        code, _, err = self._delete("tail")
        self.assertEqual(code, 1)
        self.assertIn("pilfer delete --file secrets.yml tail", err)
        self.assertEqual(self.vault.read_bytes(), self.before)
        self.assertEqual(self._delete("--file", "secrets.yml", "tail")[0], 0)

    def test_open_file_is_refused(self) -> None:
        self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)
        self.assertEqual(self._delete("tail")[0], 4)
        self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)
        self.assertEqual(self.vault.read_bytes(), self.before)

    def test_no_message_carries_a_value(self) -> None:
        for args in (
            ("aws.prod.secret_key",),
            ("users[0].password", "--json"),
            ("users",),
            ("users[1]",),
            ("users[1].password.x",),
            ("--dry-run", "users[1].password"),
        ):
            _, out, err = self._delete(*args)
            for secret in SECRETS:
                self.assertNotIn(secret, out + err)

    def test_an_extra_argument_is_a_usage_error(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            main(["delete", "tail", "value"])
        self.assertEqual(caught.exception.code, 2)


class TestDeleteInline(DeleteBase):
    def test_needs_the_flag(self) -> None:
        inline = self._inline()
        before = inline.read_bytes()
        code, _, err = self._delete("api.token")
        self.assertEqual(code, 5)
        self.assertIn("pass --include-encrypted-vars to delete it", err)
        self.assertEqual(inline.read_bytes(), before)

    def test_deletes_the_block(self) -> None:
        inline = self._inline()
        before = inline.read_bytes()
        args = ("--include-encrypted-vars", "api.token")
        code, out, _ = self._delete("--dry-run", *args)
        self.assertEqual((code, out), (0, "would delete api.token in inline.yml\n"))
        self.assertEqual(inline.read_bytes(), before)
        code, out, err = self._delete(*args)
        self.assertEqual((code, out, err), (0, "deleted api.token in inline.yml\n", ""))
        self.assertEqual(inline.read_text(), "plain: visible\napi: {}\n")
        self.assertNotIn(INLINE_SECRET, out + err)

    def test_needs_no_password_and_keeps_its_neighbours(self) -> None:
        inline = self._inline()
        block = inline.read_text().split("api:\n", 1)[1]
        self.vault.unlink()  # nothing left that has to be decrypted
        text = (
            f"---\na: ü\n---\napi:\n  # about other\n{block.replace('token', 'other')}{block}z: 1\n"
        )
        inline.write_text(text, encoding="utf-8")
        code, _, err = self._main("delete", "--include-encrypted-vars", "api.token")
        self.assertEqual(code, 0, err)
        self.assertEqual(
            inline.read_text(encoding="utf-8"),
            f"---\na: ü\n---\napi:\n  # about other\n{block.replace('token', 'other')}z: 1\n",
        )


if __name__ == "__main__":
    unittest.main()
