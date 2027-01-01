"""pilfer find-keys, update and nested set paths: key names only, never values."""

import contextlib
import io
import json
import os
import pty
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml
from ansible.parsing.vault import VaultLib, VaultSecret

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from test_vault_set import PASSWORD, VaultSetBase, _vault

from pilfer import errors as pilfer_errors
from pilfer import inline as pilfer_inline
from pilfer import scan as pilfer_scan
from pilfer import session as pilfer_session
from pilfer.cli import main
from pilfer.errors import PilferError
from pilfer.key_paths import parse_key_path, render_key_path, walk_keys
from pilfer.vault_set import DRY_RUN_UNCHECKED, set_keys

SECRETS = ("sv-one-do-not-print", "sv-two-do-not-print", "sv-three-do-not-print")
NESTED = (
    "# keep this comment\n"
    "aws:\n"
    "  prod:\n"
    f"    secret_key: {SECRETS[0]}  # prod note\n"
    "    region: eu-west-1\n"
    "users:\n"
    "  - name: alice\n"
    f"    password: {SECRETS[1]}\n"
    "  - name: bob\n"
    f"    password: {SECRETS[2]}\n"
    "tail: done\n"
)
INLINE_SECRET = "inline-secret-do-not-print"


class FindKeysBase(VaultSetBase):
    def setUp(self) -> None:
        super().setUp()
        self.vault = self._encrypt(NESTED)
        self.before = self.vault.read_bytes()

    def _inline(self, name: str = "inline.yml", label: str | None = "prod") -> Path:
        secret = VaultSecret(PASSWORD.encode())
        cipher = VaultLib([]).encrypt(INLINE_SECRET.encode(), secret=secret, vault_id=label)
        body = "".join(f"          {line}\n" for line in cipher.decode().splitlines())
        path = self.directory / name
        path.write_text(f"plain: visible\napi:\n  token: !vault |\n{body}", encoding="utf-8")
        return path

    def _session(self, *entries: dict) -> None:
        Path(pilfer_session.temp_vault_file_list_path).write_text(
            json.dumps({"version": pilfer_session.SESSION_VERSION, "entries": list(entries)}),
            encoding="utf-8",
        )

    def _main(self, *argv: str):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*argv])
        return code, out.getvalue(), err.getvalue()

    def _find(self, *args: str):
        return self._main("find-keys", "-p", str(self.password), *args)

    def _plain(self, path: Path | None = None) -> dict:
        return yaml.safe_load(_vault().decrypt((path or self.vault).read_bytes()))

    def _non_yaml_vaults(self) -> None:
        (self.directory / "files").mkdir()
        conf = "[main]\nname = x\npassword = {{ vault_pw }}\n"
        (self.directory / "files" / "app.conf").write_bytes(_vault().encrypt(conf.encode()))
        (self.directory / "files" / "blob.dat").write_bytes(
            _vault().encrypt(b"\xff\xfe\x00\x80" * 20)
        )


class TestKeyPaths(unittest.TestCase):
    def test_parse_and_render_round_trip(self) -> None:
        cases: tuple[tuple[str, list[str | int]], ...] = (
            ("a", ["a"]),
            ("aws.prod.secret_key", ["aws", "prod", "secret_key"]),
            ("users[0].password", ["users", 0, "password"]),
            ("aws['key.with.dots']", ["aws", "key.with.dots"]),
            ("['']", [""]),  # what render_key_path prints for an empty key
            ('aws["it\'s"]', ["aws", "it's"]),
        )
        for text, path in cases:
            with self.subTest(text=text):
                self.assertEqual(parse_key_path(text), path)
                self.assertEqual(parse_key_path(render_key_path(path)), path)

    def test_bad_paths_are_refused_without_echoing_them(self) -> None:
        for text in ("", "a..b", "1a", "a[", "a['x'", "[0]", "a b", "a.b-c"):
            with self.subTest(text=text), self.assertRaises(PilferError) as caught:
                parse_key_path(text)
            if text:
                self.assertNotIn(text, str(caught.exception))


class TestWalkKeys(unittest.TestCase):
    @staticmethod
    def _paths(text: str) -> list:
        return [found.path for found in walk_keys(yaml.compose(text))]

    def test_merge_keys_are_skipped_and_anchor_keys_listed_where_defined(self) -> None:
        paths = self._paths("base: &b {secret: x}\nc:\n  <<: *b\n  own: 1\n")
        self.assertEqual(paths, [["base"], ["base", "secret"], ["c"], ["c", "own"]])

    def test_repeated_keys_are_all_listed_and_compared_by_text(self) -> None:
        self.assertEqual(self._paths("tok: a\ntok: !vault x\n"), [["tok"], ["tok"]])
        self.assertEqual(self._paths("yes: 1\ntrue: 2\n"), [["yes"], ["true"]])

    def test_an_alias_is_walked_once_so_a_loop_or_a_bomb_ends(self) -> None:
        self.assertEqual(self._paths("a: &a [*a]\n"), [["a"]])
        bomb = ["a0: &a0 [{k: v}]"] + [f"a{n}: &a{n} [*a{n - 1}, *a{n - 1}]" for n in range(1, 31)]
        self.assertEqual(len(self._paths("\n".join(bomb) + "\n")), 32)


class TestFindKeys(FindKeysBase):
    def test_lists_paths_and_never_prints_values(self) -> None:
        self._encrypt('"odd.key": ' + SECRETS[0] + "\n", "odd.yml")
        for extra in ((), ("--json",), ("-l",)):
            with self.subTest(extra=extra):
                code, out, err = self._find(*extra)
                self.assertEqual(code, 0, err)
                for secret in (*SECRETS, INLINE_SECRET):
                    self.assertNotIn(secret, out + err)
        code, out, _ = self._find()
        lines = out.splitlines()
        self.assertIn("secrets.yml: aws.prod.secret_key", lines)
        self.assertIn("secrets.yml: users[1].password", lines)
        self.assertIn("odd.yml: ['odd.key']", lines)

    def test_matching_rules(self) -> None:
        def paths(*args: str) -> list[str]:
            code, out, _ = self._find(*args)
            self.assertIn(code, (0, 1))
            return [line.split(": ", 1)[1] for line in out.splitlines()]

        self.assertEqual(paths("secret_key"), ["aws.prod.secret_key"])
        self.assertEqual(paths("secret"), [])  # a plain word is an exact match
        self.assertEqual(paths("*_key"), ["aws.prod.secret_key"])
        self.assertEqual(paths("SECRET_KEY"), [])
        self.assertEqual(paths("-i", "SECRET_KEY"), ["aws.prod.secret_key"])
        self.assertEqual(paths("-E", "ecret"), ["aws.prod.secret_key"])
        self.assertEqual(sorted(paths("tail", "region")), ["aws.prod.region", "tail"])
        self.assertEqual(
            paths("--path", "aws.*"), ["aws.prod", "aws.prod.region", "aws.prod.secret_key"]
        )
        self.assertEqual(len(paths()), 10)  # no pattern: every key

    def test_exit_status(self) -> None:
        self.assertEqual(self._find("nonexistent")[0], 1)
        code, _, err = self._find("-E", "(")
        self.assertEqual(code, 2)
        self.assertIn("regular expression", err)

    def test_json_lines(self) -> None:
        code, out, _ = self._find("--json", "password")
        self.assertEqual(code, 0)
        records = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(
            [r["path"] for r in records], [["users", 0, "password"], ["users", 1, "password"]]
        )
        first = records[0]
        self.assertEqual(set(first), {"file", "key", "path", "kind", "open", "vault_id"})
        self.assertEqual(
            (first["file"], first["key"], first["kind"], first["open"], first["vault_id"]),
            ("secrets.yml", "password", "file", False, "default"),
        )

    def test_files_with_matches(self) -> None:
        self._encrypt("password: x\n", "other.yml")
        code, out, _ = self._find("-l", "password")
        self.assertEqual((code, out.splitlines()), (0, ["other.yml", "secrets.yml"]))

    def test_inline_values_need_the_flag(self) -> None:
        self._inline()
        self.assertEqual(self._find("token")[0], 1)
        code, out, err = self._find("--include-encrypted-vars", "--json", "token")
        self.assertEqual(code, 0, err)
        record = json.loads(out)
        self.assertEqual(
            (record["kind"], record["path"], record["vault_id"]),
            ("inline", ["api", "token"], "prod"),
        )
        self.assertNotIn(INLINE_SECRET, out + err)
        _, out, _ = self._find("--include-encrypted-vars", "token")
        self.assertEqual(out.strip(), "inline.yml: api.token  (inline)")

    def test_open_session_reads_plaintext_and_tags_open(self) -> None:
        self._inline()
        code, _, err = self._main("open", "-p", str(self.password), "--include-encrypted-vars")
        self.assertEqual(code, 0, err)
        code, out, err = self._find("--include-encrypted-vars", "--json")
        self.assertEqual(code, 0, err)
        for secret in (*SECRETS, INLINE_SECRET):
            self.assertNotIn(secret, out + err)
        records = [json.loads(line) for line in out.splitlines()]
        self.assertTrue(all(r["open"] for r in records))
        by_path = {tuple(r["path"]): r for r in records}
        self.assertEqual(by_path[("api", "token")]["kind"], "inline")
        self.assertEqual(by_path[("api", "token")]["vault_id"], "prod")
        self.assertEqual(by_path[("aws", "prod", "secret_key")]["kind"], "file")
        _, text, terr = self._find("--include-encrypted-vars")
        for secret in (*SECRETS, INLINE_SECRET):
            self.assertNotIn(secret, text + terr)
        _, text, _ = self._find("secret_key")
        self.assertRegex(text.strip(), r"^secrets\.yml:\s+aws\.prod\.secret_key\s+\(open\)$")
        self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)


class TestFindKeysHardening(FindKeysBase):
    def test_planted_session_symlink_inside_the_project_is_not_followed(self) -> None:
        target = self.directory / "real.yml"
        target.write_text("inside_secret_name: x\n", encoding="utf-8")
        evil = self.directory / "evil.yml"
        evil.symlink_to(target)
        Path(str(evil) + pilfer_session.OPEN_SIDECAR_SUFFIX).write_text("{}", encoding="utf-8")
        self._session({"kind": "file", "path": str(evil)})
        code, out, err = self._find()
        self.assertEqual(code, 2)
        self.assertNotIn("inside_secret_name", out + err)

    def test_oversized_file_keeps_its_marker_and_is_reported_too_large(self) -> None:
        limit = 2**20
        big = (self.directory / "big.yml").resolve()
        big.write_bytes(pilfer_inline.MARKER_PREFIX.encode() + b"x" * limit)
        with mock.patch.object(pilfer_session, "MAX_READ_BYTES", limit):
            scan = pilfer_scan.scan_project(announce_skips=False)
            code, _, err = self._find("tail")
        self.assertIn(str(big), scan.marker_files)
        self.assertNotIn(str(big), [t["path"] for t in scan.targets])
        self.assertIn((str(big), "too large (over 1 MiB)"), scan.unreadable)
        self.assertEqual(code, 2)
        self.assertIn("big.yml: too large (over 1 MiB)", err)

    def test_oversized_non_vault_without_marker_is_skipped_silently(self) -> None:
        for name in ("big.log", "big.json", "big.csv", "big"):
            (self.directory / name).write_bytes(b"x" * (2**20 + 1))
        with mock.patch.object(pilfer_session, "MAX_READ_BYTES", 2**20):
            scan = pilfer_scan.scan_project(announce_skips=False)
            code, _, err = self._find("tail")
        self.assertEqual((scan.unreadable, scan.unreadable_other), ([], []))
        self.assertEqual(code, 0, err)
        self.assertNotIn("too large", err)

    def test_skipped_vault_values_are_listed_in_path_order(self) -> None:
        paths = [str(self.directory / f"{name}.yml") for name in "fedcbag"]
        scan = pilfer_scan.ProjectScan(skipped_vault_values=[(path, 1) for path in paths])
        text = pilfer_scan.describe_skipped_vault_values(scan)
        positions = [text.index(f"{name}.yml (1)") for name in "abcde"]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("f.yml", text)
        self.assertNotIn("g.yml", text)

    def test_whole_file_vault_with_a_tab_comment_lists_its_keys(self) -> None:
        # Ansible reads `5432<TAB># default`; PyYAML rejects it. Listing is read-only.
        self._encrypt("db_port: 5432\t# default\nother: 1\n", "tabbed.yml")
        code, out, err = self._find("db_port")
        self.assertEqual(code, 0, err)
        self.assertIn("db_port", out)

    def test_inline_file_with_a_tab_comment_lists_its_keys(self) -> None:
        inline = self._inline("tabbed_inline.yml")
        inline.write_text(
            "port: 80\t# http\n" + inline.read_text(encoding="utf-8"), encoding="utf-8"
        )
        code, out, err = self._find("--include-encrypted-vars", "token")
        self.assertEqual(code, 0, err)
        self.assertIn("token", out)

    def test_a_vaulted_non_yaml_file_holds_no_keys_and_is_no_failure(self) -> None:
        self._non_yaml_vaults()
        code, out, err = self._find("tail")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines(), ["secrets.yml: tail"])
        self.assertEqual(err, "")

    def test_a_vaulted_non_yaml_file_is_no_failure_while_a_session_is_open(self) -> None:
        self._non_yaml_vaults()
        self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)
        try:
            code, out, err = self._find("tail")
        finally:
            self._main("close", "-p", str(self.password))
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines(), ["secrets.yml: tail  (open)"])

    def test_a_whole_file_vault_that_does_not_decrypt_is_still_a_failure(self) -> None:
        (self.directory / "other.conf").write_bytes(_vault("a-different-password").encrypt(b"x"))
        code, _, err = self._find("tail")
        self.assertEqual(code, 2)
        self.assertIn("other.conf", err)

    def test_a_yaml_vault_that_does_not_parse_is_warned_about(self) -> None:
        self._non_yaml_vaults()  # not YAML by name either: no warning
        broken = {"a.yml": b"ok: 1\nx: [hunter2\n", "b.YAML": b"\xff", "c.json": b'{"x": "hunter2'}
        for name, plaintext in broken.items():
            (self.directory / name).write_bytes(_vault().encrypt(plaintext))
        (self.directory / "no_suffix").write_bytes(_vault().encrypt(b"x: [hunter2\n"))
        for command, code in ((("find-keys", "nope"), 1), (("delete", "nope"), 5)):
            with self.subTest(command=command):
                got, out, err = self._main(command[0], "-p", str(self.password), command[1])
                self.assertEqual(got, code)
                self.assertEqual(err.count("its keys are not searched"), 3, err)
                for name in broken:
                    self.assertRegex(err, rf"warning: \S*{name}: file ")
                self.assertRegex(err, r"a\.yml: file does not parse as YAML \(line \d+\)")
                self.assertNotIn("hunter2", out + err)
        # A key found elsewhere is still used; the warning does not change the result.
        code, _, err = self._main("delete", "-p", str(self.password), "--dry-run", "tail")
        self.assertEqual(code, 0)
        self.assertIn("a.yml: file does not parse", err)
        code, _, err = self._main("get", "-p", str(self.password), "--file", "a.yml", "nope")
        self.assertEqual((code, err.count("its keys are not searched")), (5, 1))

    def test_many_broken_yaml_vaults_are_summarised(self) -> None:
        for i in range(8):
            (self.directory / f"b{i}.yml").write_bytes(_vault().encrypt(b"x: [\n"))
        err = self._find("nope")[2]
        self.assertEqual(err.count("its keys are not searched"), 5)
        self.assertIn("... and 3 more warning(s)", err)

    def test_an_open_yaml_file_broken_by_an_edit_is_warned_about(self) -> None:
        self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)
        self.vault.write_text("x: [hunter2\n")
        code, out, err = self._find("tail")
        self.assertEqual(code, 1)
        self.assertIn("does not parse as YAML", err)
        self.assertNotIn("hunter2", out + err)

    def test_malformed_envelope_is_reported_as_format_error(self) -> None:
        (self.directory / "bad.yml").write_bytes(b"$ANSIBLE_VAULT;1.1\nzz\n")
        _code, _out, err = self._find("tail")
        self.assertIn("vault format error (the file is damaged)", err)

    def test_corrupt_body_is_reported_as_format_error(self) -> None:
        (self.directory / "bad.yml").write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nnot-hex!\n")
        _code, _out, err = self._find("tail")
        self.assertIn("vault format error (the file is damaged)", err)
        self.assertNotIn("could not decrypt with this vault password", err)

    def test_find_keys_notes_unsupported_vault_values(self) -> None:
        (self.directory / "odd.yml").write_text(
            "k: !vault |-\n  $ANSIBLE_VAULT;1.1;AES256\n  3030\n", encoding="utf-8"
        )
        _, _, err = self._find("--include-encrypted-vars", "tail")
        self.assertIn("pilfer: warning: 1 !vault value(s)", err)
        self.assertIn("odd.yml (1)", err)
        self.assertIn("their keys are not searched", err)

    def test_prompt_without_a_terminal_is_refused_once(self) -> None:
        (self.directory / "second.yml").write_bytes(self.before)
        for argv in (("find-keys", "-J"), ("update", "-J", "tail", "v")):
            with self.subTest(argv=argv[0]):
                with mock.patch("pilfer.vault_secrets._can_prompt", return_value=False):
                    code, _, err = self._main(*argv)
                self.assertEqual(code, 2 if argv[0] == "find-keys" else 3)
                self.assertEqual(err.count("asks for the password on a terminal"), 1, err)
                self.assertNotIn("not found", err)
                self.assertNotIn("no key matched", err)

    def test_fifo_does_not_block_the_scan(self) -> None:
        os.mkfifo(self.directory / "pipe.yml")
        self._guard()
        code, out, err = self._find("tail")
        self.assertEqual(code, 0, err)
        self.assertIn("secrets.yml", out)

    def test_text_output_escapes_control_characters(self) -> None:
        self._encrypt('"a\\e[31mb": 1\n', "we\x1bird.yml")
        code, out, err = self._find()
        self.assertEqual(code, 0, err)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)
        code, out, _ = self._find("--json", "-E", "mb$")
        self.assertIn("\\u001b", out)  # JSON keeps its own escaping

    def test_safe_text_escapes_what_is_not_printable(self) -> None:
        for raw, escaped in (("\x1b", "\\x1b"), ("\n", "\\n"), ("\u202e", "\\u202e")):
            with self.subTest(raw=raw):
                self.assertEqual(pilfer_errors.safe_text(f"a{raw}b"), f"a{escaped}b")
        self.assertEqual(
            pilfer_errors.safe_text("caf\u00e9 \u65e5\u672c"), "caf\u00e9 \u65e5\u672c"
        )

    def test_path_match_treats_brackets_literally(self) -> None:
        code, out, err = self._find("--path", "users[0].password")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn("users[0].password", out)

    def test_unreadable_vault_file_is_an_error(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        blocked = self._encrypt("x: 1\n", "blocked.yml")
        blocked.chmod(0)
        try:
            code, _, err = self._find("tail")
        finally:
            blocked.chmod(0o600)
        self.assertEqual(code, 2)
        self.assertIn("blocked.yml: Permission denied", err)

    def test_wrong_password_names_the_file_once(self) -> None:
        self._encrypt("other: 1\n", "other.yml")
        wrong = self._password_file("wrong", "not-the-password")
        code, _, err = self._main("find-keys", "-p", str(wrong))
        self.assertEqual(code, 2)
        self.assertEqual(err.count("secrets.yml"), 1, err)
        self.assertEqual(err.count("other.yml"), 1, err)

    def test_decrypt_failure_names_the_vault_id(self) -> None:
        secret = VaultSecret(PASSWORD.encode())
        cipher = VaultLib([]).encrypt(b"x: 1\n", secret=secret, vault_id="prod")
        (self.directory / "labelled.yml").write_bytes(cipher)
        wrong = self._password_file("wrong", "not-the-password")
        code, _, err = self._main("find-keys", "-p", str(wrong))
        self.assertEqual(code, 2)
        self.assertIn(
            "could not decrypt with the loaded vault passwords (file uses vault id 'prod')", err
        )

    def test_files_with_matches_and_json_are_exclusive(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self._find("-l", "--json")


class TestInlineNeedsAYamlName(FindKeysBase):
    """A README quoting an encrypt_string example is no inline target; a vaulted file of any name is."""

    def _readme(self) -> Path:
        cipher = _vault("some-other-password").encrypt(b"example", vault_id=None)
        body = "".join(f"          {line}\n" for line in cipher.decode().splitlines())
        readme = self.directory / "roles" / "db" / "README.md"
        readme.parent.mkdir(parents=True)
        readme.write_text(
            f"Create one with ansible-vault:\n\n```yaml\ndb_password: !vault |\n{body}```\n",
            encoding="utf-8",
        )
        return readme

    def _get_value(self, *args: str):
        """Run get on an inline key with a pipe for stdout. Returns (code, value or stderr)."""
        out, err = _Stdout(), io.StringIO()
        argv = ["get", "-p", str(self.password), "--include-encrypted-vars", *args]
        with mock.patch.object(sys, "stdout", out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.buffer.getvalue().decode() if code == 0 else err.getvalue()

    def test_a_readme_example_does_not_break_find_keys_or_get(self) -> None:
        self._inline("vars.yml")
        self._readme()
        code, out, err = self._find("--include-encrypted-vars")
        self.assertEqual(code, 0, err)
        self.assertNotIn("README.md", out + err)
        self.assertIn("vars.yml: api.token  (inline)", out)
        self.assertEqual(self._get_value("api.token"), (0, INLINE_SECRET))

    def test_rekey_names_a_readme_with_vault_blocks_and_leaves_it_alone(self) -> None:
        self._inline("vars.yml")
        readme = self._readme()
        before = readme.read_bytes()
        new = self._password_file("new-password", "new-password")
        code, out, err = self._main(
            "rekey", "--old-vault-password-file", str(self.password), "--new-vault-password-file", str(new),
            "--dry-run", "--yes",
        )  # fmt: skip
        self.assertEqual(code, 0, err)
        self.assertIn("README.md", out + err)
        self.assertIn("not rekeyed", out + err)
        self.assertEqual(readme.read_bytes(), before)

    def test_a_vaulted_file_of_any_name_is_still_a_target(self) -> None:
        (self.directory / "app.conf").write_bytes(_vault().encrypt(b"[main]\nname = x\n"))
        scan = pilfer_scan.scan_project(include_encrypted_vars=True, announce_skips=False)
        self.assertIn("app.conf", [os.path.basename(t["path"]) for t in scan.targets])
        self.assertEqual(scan.inline_other_names, [])

    def test_a_named_file_is_classified_by_content(self) -> None:
        odd = self._inline("odd.txt")
        self.assertEqual(self._get_value("--file", str(odd), "api.token"), (0, INLINE_SECRET))


class TestNestedSet(FindKeysBase):
    def test_replaces_nested_and_indexed_values_keeping_comments(self) -> None:
        set_keys(
            self.vault,
            {"aws.prod.secret_key": "new1", "users[1].password": "new2"},
            str(self.password),
        )
        data = self._plain()
        self.assertEqual(data["aws"]["prod"]["secret_key"], "new1")
        self.assertEqual(data["users"][1]["password"], "new2")
        self.assertEqual(data["users"][0]["password"], SECRETS[1])
        text = _vault().decrypt(self.vault.read_bytes()).decode()
        self.assertIn("# keep this comment", text)
        self.assertIn("# prod note", text)

    def test_creates_missing_mappings(self) -> None:
        actions = set_keys(
            self.vault,
            {
                "aws.staging.key": "k1",
                "aws.prod.extra": "k2",
                "fresh.a.b": "k3",
                "aws['x.y']": "k4",
            },
            str(self.password),
        )
        self.assertEqual(set(actions.values()), {"added"})
        data = self._plain()
        self.assertEqual(data["aws"]["staging"], {"key": "k1"})
        self.assertEqual(data["aws"]["prod"]["extra"], "k2")
        self.assertEqual(data["fresh"], {"a": {"b": "k3"}})
        self.assertEqual(data["aws"]["x.y"], "k4")
        self.assertEqual(data["tail"], "done")

    def test_refusals_leave_the_file_alone(self) -> None:
        for key in (
            "tail.child",  # parent is a scalar
            "users.name",  # parent is a list
            "aws[0]",  # parent is a mapping
            "users[5].password",  # index out of range
            "aws.prod",  # target is a mapping, not a scalar
            "users[7]",
            "fresh[0].x",  # would need a new list
        ):
            with self.subTest(key=key), self.assertRaises(PilferError) as caught:
                set_keys(self.vault, {key: "v"}, str(self.password))
            self.assertNotIn("sv-", str(caught.exception))
            self._assert_untouched()

    def test_a_path_starting_with_an_index_is_refused_with_advice(self) -> None:
        listed = self._encrypt("- name: a\n  password: p\n", "listed.yml")
        before = listed.read_bytes()
        pw = str(self.password)
        for argv in (
            ("set", "-p", pw, str(listed), "[0].password", "v"),
            ("update", "-p", pw, "--file", str(listed), "[0].password", "v"),
        ):
            with self.subTest(command=argv[0]):
                code, _, err = self._main(*argv)
                self.assertEqual(code, 1, err)
                self.assertIn("starts with a list index", err)
                self.assertIn("pilfer open", err)
                self.assertEqual(listed.read_bytes(), before)

    def test_top_level_names_must_be_identifiers(self) -> None:
        with self.assertRaises(PilferError):
            set_keys(self.vault, {"['a.b']": "v"}, str(self.password))

    def test_create_false_refuses_a_missing_key(self) -> None:
        with self.assertRaises(PilferError):
            set_keys(self.vault, {"aws.prod.nope": "v"}, str(self.password), create=False)
        self.assertEqual(
            set_keys(self.vault, {"tail": "x"}, str(self.password), create=False),
            {"tail": "updated"},
        )


class TestUpdate(FindKeysBase):
    def _update(self, *args: str):
        return self._main("update", "-p", str(self.password), *args)

    def test_updates_the_one_file_that_has_the_key(self) -> None:
        self._encrypt("other: 1\n", "other.yml")
        code, out, err = self._update("aws.prod.secret_key", "brand-new-value")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[0], "updated aws.prod.secret_key in secrets.yml")
        self.assertNotIn("brand-new-value", out + err)
        self.assertEqual(self._plain()["aws"]["prod"]["secret_key"], "brand-new-value")

    def test_dry_run_with_the_stored_value_says_unchanged(self) -> None:
        code, out, err = self._update("--dry-run", "tail", "done")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[0], "unchanged tail in secrets.yml")
        code, out, _ = self._update("--dry-run", "tail", "other")
        self.assertEqual(out.splitlines()[0], "would update tail in secrets.yml")

    def test_value_from_stdin(self) -> None:
        stdin = io.TextIOWrapper(io.BytesIO(b"from-stdin\n"))
        original = sys.stdin
        sys.stdin = stdin
        self.addCleanup(setattr, sys, "stdin", original)
        self.assertEqual(self._update("tail")[0], 0)
        self.assertEqual(self._plain()["tail"], "from-stdin")

    def test_missing_key_points_to_set(self) -> None:
        code, _, err = self._update("nope.key", "v")
        self.assertEqual(code, 5)
        self.assertIn("pilfer create FILE KEY", err)
        self._assert_untouched()

    def test_ambiguous_listing_is_capped_and_names_are_escaped(self) -> None:
        for number in range(7):
            self._encrypt("tail: other\n", f"o{number}.yml")
        self._encrypt("tail: other\n", "ev\nil.yml")
        code, _, err = self._update("tail", "v")
        self.assertEqual(code, 6)
        self.assertIn("is in 9 files", err)
        self.assertIn("  ... and 4 more", err)
        lines = err.splitlines()
        start = next(i for i, line in enumerate(lines) if "is in 9 files" in line) + 1
        listed = []
        for line in lines[start:]:
            if not line.startswith("  "):
                break
            listed.append(line)
        self.assertEqual(len(listed), 6, err)
        self.assertNotIn("ev\nil", err)

    def test_ambiguous_key_lists_files_and_file_picks_one(self) -> None:
        other = self._encrypt("tail: other\n", "other.yml")
        code, _, err = self._update("tail", "v")
        self.assertEqual(code, 6)
        self.assertIn("--file", err)
        self.assertIn("secrets.yml", err)
        self.assertIn("other.yml", err)
        self.assertEqual(self._plain()["tail"], "done")
        code, _, err = self._update("--file", "other.yml", "tail", "v")
        self.assertEqual(code, 0, err)
        self.assertEqual(self._plain(other)["tail"], "v")
        self.assertEqual(self._plain()["tail"], "done")

    def test_oversized_file_is_a_failed_file(self) -> None:
        with mock.patch("pilfer.session.MAX_READ_BYTES", 2**20):
            big = (self.directory / "big.yml").resolve()
            big.write_text("$ANSIBLE_VAULT;1.1;AES256\n" + "x" * 2**20, encoding="utf-8")
            code, _, err = self._find("tail")
            self.assertEqual(code, 2)
            self.assertIn("big.yml: too large", err)
            # open ignores unreadable files.
            self.assertEqual(self._main("open", "-p", str(self.password))[0], 0, err)

    def test_inline_needs_the_flag_and_keeps_its_label(self) -> None:
        inline = self._inline()
        before = inline.read_bytes()
        code, _, err = self._update("api.token", "v")
        self.assertEqual(code, 5)
        self.assertIn("--include-encrypted-vars", err)
        self.assertEqual(inline.read_bytes(), before)
        code, out, err = self._update("--include-encrypted-vars", "api.token", "inline-new")
        self.assertEqual(code, 0, err)
        self.assertNotIn("inline-new", out + err)
        after = inline.read_bytes()
        self.assertIn(b"$ANSIBLE_VAULT;1.2;AES256;prod", after)
        self.assertTrue(after.startswith(b"plain: visible\napi:\n  token: !vault |\n"))
        loaded = yaml.load(after, Loader=_VaultLoader)
        self.assertEqual(_vault().decrypt(loaded["api"]["token"].encode()).decode(), "inline-new")

    def test_refuses_a_file_open_in_a_session(self) -> None:
        self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)
        code, _, err = self._update("tail", "v")
        self.assertEqual(code, 4)
        self.assertIn("open in a pilfer session", err)
        self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)


GET_VALUES = (
    "str_plain: hello world\n"
    'padded: "line one\\nunicode \u2603 caf\u00e9\\n"\n'
    "port: 5432\n"
    "flag: true\n"
    "off: no\n"
    "ratio: 1.5\n"
    "quoted_number: '007'\n"
    "nothing: null\n"
    "empty:\n"
    "blank: ''\n"
    "spaces: '  '\n"
    "mapping:\n  inner: MAPPING-SECRET\n"
    "items:\n  - LIST-SECRET\n  - two\n"
    "nest:\n  a:\n    b:\n      c: deep-secret\n"
    "users:\n  - name: alice\n    password: pw-alice\n  - name: bob\n    password: pw-bob\n"
    "'a':\n  'x.y': dotted-secret\n"
    "tail: done\n"
)
_ROOT = Path(__file__).resolve().parent.parent


class _Stdout:
    """A stdout stand-in with a byte stream and no terminal, like a pipe."""

    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def isatty(self) -> bool:
        return False

    def write(self, text: str) -> int:
        return self.buffer.write(text.encode())

    def flush(self) -> None:
        pass


class TestGet(FindKeysBase):
    def setUp(self) -> None:
        super().setUp()
        self.vault = self._encrypt(GET_VALUES)
        self.before = self.vault.read_bytes()

    def _tree(self, root: Path) -> dict:
        return {
            str(path.relative_to(root)): path.read_bytes() if path.is_file() else None
            for path in sorted(root.rglob("*"))
        }

    def _get(self, *args: str, password: bool = True):
        """Run get with a pipe for stdout. Returns (code, stdout bytes, stderr)."""
        argv = ["get", *(["-p", str(self.password)] if password else []), *args]
        tree = self._tree(self.directory)
        out, err = _Stdout(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), contextlib.redirect_stderr(err):
            code = main(argv)
        self.assertEqual(self._tree(self.directory), tree, "get changed the tree")
        return code, out.buffer.getvalue(), err.getvalue()

    def _child(self, *args: str, show: bool = False):
        """Run pilfer get as a child whose stdout is a terminal. Returns (code, output, stderr)."""
        master, slave = pty.openpty()
        argv = [
            sys.executable,
            str(_ROOT / "pilfer.py"),
            "get",
            *(["--show"] if show else []),
            *args,
        ]
        try:
            child = subprocess.Popen(
                argv,
                cwd=self.directory,
                stdin=subprocess.DEVNULL,
                stdout=slave,
                stderr=subprocess.PIPE,
            )
        finally:
            os.close(slave)
        chunks = []
        try:
            while True:
                try:
                    data = os.read(master, 4096)
                except OSError:  # EIO: the child closed its end
                    break
                if not data:
                    break
                chunks.append(data)
        finally:
            os.close(master)
        _, err = child.communicate(timeout=60)
        return child.returncode, b"".join(chunks), err.decode()

    def test_piped_string_is_exact_bytes_without_a_newline(self) -> None:
        code, out, err = self._get("str_plain")
        self.assertEqual((code, out, err), (0, b"hello world", ""))
        # --show changes nothing when stdout is not a terminal.
        self.assertEqual(self._get("--show", "str_plain"), (0, b"hello world", ""))

    def test_trailing_newline_and_unicode_round_trip(self) -> None:
        code, out, err = self._get("padded")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "line one\nunicode \u2603 caf\u00e9\n".encode())
        self.assertEqual(self._get("quoted_number")[1], b"007")

    def test_numbers_and_booleans_print_as_yaml_reads_them(self) -> None:
        for key, expected in (("port", b"5432"), ("flag", b"true"), ("off", b"false")):
            with self.subTest(key=key):
                self.assertEqual(self._get(key), (0, expected, ""))
        code, out, err = self._get("ratio")
        self.assertEqual((code, out, err), (0, b"1.5", ""))

    def test_nested_and_indexed_and_dotted_paths(self) -> None:
        for key, expected in (
            ("nest.a.b.c", b"deep-secret"),
            ("users[1].password", b"pw-bob"),
            ("users[0].name", b"alice"),
            ("a['x.y']", b"dotted-secret"),
        ):
            with self.subTest(key=key):
                self.assertEqual(self._get(key), (0, expected, ""))

    def test_mapping_list_and_null_are_refused_without_the_value(self) -> None:
        for key in ("mapping", "items", "nothing", "empty"):
            with self.subTest(key=key):
                code, out, err = self._get(key)
                self.assertEqual((code, out), (1, b""))
                self.assertIn(key, err)
                for secret in ("MAPPING-SECRET", "LIST-SECRET"):
                    self.assertNotIn(secret, err)

    def test_an_empty_string_is_refused_but_whitespace_prints(self) -> None:
        # An empty secret piped into a command fails somewhere less obvious.
        code, out, err = self._get("blank")
        self.assertEqual((code, out), (1, b""))
        self.assertIn("blank is empty", err)
        self.assertEqual(self._get("spaces"), (0, b"  ", ""))

    def test_a_path_starting_with_an_index_is_refused(self) -> None:
        code, out, err = self._get("[0]")
        self.assertEqual((code, out), (1, b""))
        self.assertIn("list index", err)

    def test_several_files_are_refused_and_file_picks_one(self) -> None:
        self._encrypt("tail: other\n", "other.yml")
        code, out, err = self._get("tail")
        self.assertEqual((code, out), (6, b""))
        self.assertIn("is in 2 files", err)
        self.assertIn("--file", err)
        self.assertIn("other.yml", err)
        self.assertEqual(self._get("--file", "other.yml", "tail"), (0, b"other", ""))
        self.assertEqual(self._get("--file", "secrets.yml", "tail"), (0, b"done", ""))

    def test_missing_key_is_not_found(self) -> None:
        code, out, err = self._get("nope.key")
        self.assertEqual((code, out), (5, b""))
        self.assertIn("not found in any vault file", err)
        self.assertNotIn("pilfer set", err)  # get creates nothing, so there is nothing to suggest

    def test_inline_value_needs_the_flag(self) -> None:
        self._inline()
        code, out, err = self._get("api.token")
        self.assertEqual((code, out), (5, b""))
        self.assertIn("pass --include-encrypted-vars to read it", err)
        self.assertNotIn(INLINE_SECRET, err)
        code, out, err = self._get("--include-encrypted-vars", "api.token")
        self.assertEqual((code, out, err), (0, INLINE_SECRET.encode(), ""))
        # The flag does not change what a whole-file key gives.
        self.assertEqual(self._get("--include-encrypted-vars", "tail")[1], b"done")

    def test_a_file_open_in_a_session_is_refused(self) -> None:
        self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)
        code, out, err = self._get("tail")
        self.assertEqual((code, out), (4, b""))
        self.assertIn("open in a pilfer session", err)
        self.assertNotIn("done", err.replace("pilfer session", ""))
        self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)

    def test_a_terminal_without_show_is_refused_before_any_password_loads(self) -> None:
        marker = self.directory / "password-ran"
        script = self.directory / "password.sh"
        script.write_text(f"#!/bin/sh\ntouch '{marker}'\necho '{PASSWORD}'\n", encoding="utf-8")
        os.chmod(script, 0o700)
        before = self._tree(self.directory)
        code, out, err = self._child("-p", str(script), "str_plain")
        self.assertEqual(code, 1, err)
        self.assertEqual(out, b"", "something was printed to the terminal")
        self.assertIn("pass --show", err)
        self.assertNotIn("hello world", err)
        self.assertFalse(marker.exists(), "the password script ran")
        self.assertEqual(self._tree(self.directory), before)

    def test_a_terminal_with_show_prints_the_value_and_a_newline(self) -> None:
        code, out, err = self._child("-p", str(self.password), "str_plain", show=True)
        self.assertEqual(code, 0, err)
        # A pty turns \n into \r\n on output.
        self.assertEqual(out.replace(b"\r\n", b"\n"), b"hello world\n")
        self.assertNotIn("hello", err)

    def test_the_tree_is_unchanged_and_nothing_is_left_behind(self) -> None:
        project = self.directory / "proj"
        project.mkdir()
        (project / "secrets.yml").write_bytes(self.vault.read_bytes())
        (project / "inline.yml").write_bytes(self._inline().read_bytes())
        os.chdir(project)
        project_tree, parent_tree = self._tree(project), self._tree(self.directory)
        for args in (
            ("str_plain",),
            ("--include-encrypted-vars", "api.token"),
            ("mapping",),
            ("nope",),
        ):
            self._get(*args)
        self.assertEqual(self._tree(project), project_tree)
        self.assertEqual(self._tree(self.directory), parent_tree)
        self.assertEqual((project / "secrets.yml").read_bytes(), self.before)

    def test_a_closed_output_pipe_exits_141_without_a_traceback(self) -> None:
        class Closed(_Stdout):
            def __init__(self) -> None:
                super().__init__()
                self.buffer = mock.Mock()
                self.buffer.write.side_effect = BrokenPipeError

        err = io.StringIO()
        with (
            mock.patch.object(sys, "stdout", Closed()),
            contextlib.redirect_stderr(err),
            mock.patch("pilfer.cli._silence_closed_pipe"),
        ):
            code = main(["get", "-p", str(self.password), "str_plain"])
        self.assertEqual(code, 141)
        self.assertNotIn("hello world", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_help(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            main(["get", "--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("Usage: pilfer get [OPTIONS] KEY", out.getvalue())
        self.assertIn("--show", out.getvalue())


class TestUpdateHardening(FindKeysBase):
    def _update(self, *args: str):
        return self._main("update", "-p", str(self.password), *args)

    def _stdin(self, data: bytes) -> None:
        original = sys.stdin
        sys.stdin = io.TextIOWrapper(io.BytesIO(data))
        self.addCleanup(setattr, sys, "stdin", original)

    def test_update_is_not_blocked_by_a_vaulted_non_yaml_file(self) -> None:
        self._non_yaml_vaults()
        self._stdin(b"changed\n")
        code, _, err = self._main("update", "-p", str(self.password), "tail")
        self.assertEqual(code, 0, err)
        self.assertEqual(self._plain()["tail"], "changed")

    def test_file_that_failed_is_not_reported_as_not_found(self) -> None:
        other = self.directory / "other.yml"
        other.write_bytes(_vault("a-different-password").encrypt(b"tail: stale\n"))
        before = other.read_bytes()
        code, _, err = self._update("--file", "other.yml", "tail", "v")
        self.assertEqual(code, 1)
        self.assertIn("other.yml could not be read (see above); nothing was changed", err)
        self.assertNotIn("not found", err)
        self.assertEqual(other.read_bytes(), before)

    def test_failing_password_script_runs_once_and_is_fatal(self) -> None:
        (self.directory / "second.yml").write_bytes(self.before)
        count = self.directory / "count"
        script = self.directory / "fail.sh"
        script.write_text(f"#!/bin/sh\necho x >> {count}\nexit 1\n", encoding="utf-8")
        script.chmod(0o700)
        before = self.vault.read_bytes()
        for argv in (("find-keys",), ("update", "tail", "v")):
            count.unlink(missing_ok=True)
            with self.subTest(argv=argv[0]):
                code, _, err = self._main(argv[0], "-p", str(script), *argv[1:])
                self.assertEqual(code, 2 if argv[0] == "find-keys" else 3, err)
                self.assertEqual(count.read_text().count("x"), 1, err)
                self.assertEqual(err.count("vault password:"), 1, err)
                self.assertNotIn("not found", err)
        self.assertEqual(self.vault.read_bytes(), before)

    def test_refuses_when_another_file_could_not_be_read(self) -> None:
        other = self.directory / "other.yml"
        other.write_bytes(_vault("a-different-password").encrypt(b"tail: stale\n"))
        other_before = other.read_bytes()
        code, _, err = self._update("tail", "v")
        self.assertEqual(code, 1)
        self.assertIn("could not be read", err)
        self.assertIn("other.yml", err)
        self.assertIn("--file", err)
        self._assert_untouched()
        self.assertEqual(other.read_bytes(), other_before)
        self.assertEqual(self._update("--file", "secrets.yml", "tail", "v")[0], 0)

    def _get_piped(self, *args: str):
        out, err = _Stdout(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), contextlib.redirect_stderr(err):
            code = main(["get", "-p", str(self.password), *args])
        return code, out.buffer.getvalue(), err.getvalue()

    def test_refusal_names_the_found_copy_and_the_command_that_uses_it(self) -> None:
        (self.directory / "other.yml").write_bytes(
            _vault("a-different-password").encrypt(b"tail: stale\n")
        )
        expected = (
            "tail is in secrets.yml, but may also be in 1 file(s) that could not be read:\n"
            "  other.yml\n"
            "If secrets.yml holds the copy you want, {verb} it with --file "
            "(and your other options):\n"
            "  pilfer {command} --file secrets.yml tail"
        )
        code, out, err = self._get_piped("tail")
        self.assertEqual((code, out), (1, b""))
        self.assertIn(expected.format(verb="read", command="get"), err)
        code, _, err = self._update("tail", "v")
        self.assertEqual(code, 1)
        self.assertIn(expected.format(verb="update", command="update"), err)
        self._assert_untouched()
        # The suggested command works as printed.
        code, out, _ = self._get_piped("--file", "secrets.yml", "tail")
        self.assertEqual((code, out), (0, b"done"))

    def test_suggested_command_quotes_the_file_and_adds_the_inline_flag(self) -> None:
        self.vault.unlink()
        self._inline("my vars.yml")
        (self.directory / "other.yml").write_bytes(
            _vault("a-different-password").encrypt(b"x: 1\n")
        )
        code, _, err = self._get_piped("--include-encrypted-vars", "api.token")
        self.assertEqual(code, 1)
        self.assertIn("  pilfer get --include-encrypted-vars --file 'my vars.yml' api.token", err)
        self.assertNotIn(INLINE_SECRET, err)

    def test_find_keys_says_how_to_use_a_match_when_a_file_failed(self) -> None:
        (self.directory / "other.yml").write_bytes(
            _vault("a-different-password").encrypt(b"tail: stale\n")
        )
        note = "to get, update or delete a key listed above, pass --file FILE"
        code, out, err = self._find("tail")
        self.assertEqual(code, 2)
        self.assertEqual(out.splitlines(), ["secrets.yml: tail"])
        self.assertIn(
            "pilfer: 1 file(s) could not be read, so matches in them are not listed; " + note,
            err,
        )
        code, _, err = self._find("no_such_key")
        self.assertEqual(code, 2)
        self.assertNotIn(note, err)

    def test_dry_run_checks_the_given_value(self) -> None:
        code, _, err = self._update("--dry-run", "tail", "")
        self.assertEqual(code, 1)
        self.assertIn("empty value", err)
        code, out, err = self._update("--dry-run", "tail", "fine")
        self.assertEqual(code, 0, err)
        self.assertNotIn("not checked", out)
        self._assert_untouched()
        with self._no_value_read():
            code, out, _ = self._update("--dry-run", "tail")
        self.assertEqual(code, 0)
        self.assertIn(DRY_RUN_UNCHECKED, out)
        self._assert_untouched()

    def test_stdin_crlf_is_stripped(self) -> None:
        self._stdin(b"v\r\n")
        self.assertEqual(self._update("tail")[0], 0)
        self.assertEqual(self._plain()["tail"], "v")


class TestAnsibleInstallDirIsSkipped(FindKeysBase):
    """`.ansible/` holds installed collections, as .venv holds packages: never searched.

    The reported case: ansible.windows ships vaults on another password as test
    fixtures under the project-local collections_path, and get, update and
    find-keys refused a key that the project's own vault holds once.
    """

    COLLECTION = Path(".ansible/collections/ansible_collections/ansible/windows")

    def setUp(self) -> None:
        super().setUp()
        fixtures = self.directory / self.COLLECTION / "tests/integration/targets/win_copy/vault"
        fixtures.mkdir(parents=True)
        # Not decryptable here: the case that made get and update refuse.
        self.foreign = fixtures / "vault-file"
        self.foreign.write_bytes(_vault("a-different-password").encrypt(b"tail: stale\n"))
        # Decryptable here: would make `tail` ambiguous if it were searched.
        self.vendored = fixtures / "same-password.yml"
        self.vendored.write_bytes(_vault().encrypt(b"tail: vendored\n"))
        # A form pilfer does not handle: would add a warning to every command.
        (fixtures / "vaulted_vars.yml").write_text(
            "k: !vault |-\n  $ANSIBLE_VAULT;1.1;AES256\n  3030\n", encoding="utf-8"
        )
        # A .ansible below the root (ansible-lint run in a role) is skipped too.
        nested = self.directory / "roles/web/.ansible"
        nested.mkdir(parents=True)
        (nested / "cache.yml").write_bytes(_vault("a-different-password").encrypt(b"x: 1\n"))
        self.installed = {p: p.read_bytes() for p in self.directory.rglob("*") if p.is_file()}
        self.installed = {p: b for p, b in self.installed.items() if ".ansible" in p.parts}

    def _get(self, *args: str):
        out, err = _Stdout(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), contextlib.redirect_stderr(err):
            code = main(["get", "-p", str(self.password), *args])
        return code, out.buffer.getvalue(), err.getvalue()

    def _pilfer_lines(self, err: str) -> list[str]:
        # Only pilfer's own lines: an import can add a library DeprecationWarning.
        return [line for line in err.splitlines() if line.startswith("pilfer")]

    def _assert_installed_untouched(self) -> None:
        for path, before in self.installed.items():
            self.assertEqual(path.read_bytes(), before, path)

    def test_find_keys_does_not_search_it(self) -> None:
        for extra in ((), ("--include-encrypted-vars",)):
            with self.subTest(extra=extra):
                code, out, err = self._find(*extra, "tail")
                self.assertEqual(code, 0, err)
                self.assertEqual(out.splitlines(), ["secrets.yml: tail"])
                self.assertEqual(self._pilfer_lines(err), [])

    def test_get_reads_the_one_project_copy(self) -> None:
        code, out, err = self._get("tail")
        self.assertEqual((code, self._pilfer_lines(err)), (0, []))
        self.assertEqual(out, b"done")
        self._assert_installed_untouched()

    def test_update_changes_the_one_project_copy(self) -> None:
        code, out, err = self._main("update", "-p", str(self.password), "tail", "v")
        self.assertEqual(code, 0, err)
        self.assertIn("updated tail in secrets.yml", out)
        self.assertEqual(self._plain()["tail"], "v")
        self._assert_installed_untouched()

    def test_a_named_file_inside_it_is_still_read(self) -> None:
        code, out, err = self._get("--file", str(self.vendored.relative_to(self.directory)), "tail")
        self.assertEqual((code, self._pilfer_lines(err)), (0, []))
        self.assertEqual(out, b"vendored")

    def test_the_skip_is_by_name_only(self) -> None:
        # The same tree under any other name is the project's: still fail closed.
        os.rename(self.directory / ".ansible", self.directory / "ansible")
        code, out, err = self._get("tail")
        self.assertEqual((code, out), (6, b""))
        self.assertIn("is in 2 files", err)
        self.assertIn("ansible/collections/ansible_collections/ansible/windows/", err)


class _VaultLoader(yaml.SafeLoader):
    pass


_VaultLoader.add_constructor("!vault", lambda loader, node: loader.construct_scalar(node))

if __name__ == "__main__":
    unittest.main()
