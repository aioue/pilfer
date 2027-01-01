"""--json failures (one JSON line on stdout), failure codes and their exit statuses."""

import contextlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from test_find_keys import INLINE_SECRET, SECRETS, FindKeysBase
from test_vault_set import _vault

from pilfer import vault_secrets
from pilfer.cli import _build_argument_parser, main
from pilfer.errors import EXIT_STATUS, PilferError

NEW_VALUE = "new-value-do-not-print"


class JsonErrorBase(FindKeysBase):
    def _main(self, *argv: str):
        """FindKeysBase._main, with a usage error's SystemExit turned into its status."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main([*argv])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _json_lines(self, out: str) -> list[dict]:
        return [json.loads(line) for line in out.splitlines()]

    def _error(self, out: str) -> dict:
        """The last stdout line, which must be the error object."""
        lines = self._json_lines(out)
        self.assertTrue(lines, "nothing on stdout")
        record = lines[-1]
        self.assertEqual(sorted(record), ["code", "error", "files"])
        return record

    def _no_secret(self, text: str) -> None:
        for secret in (*SECRETS, INLINE_SECRET, NEW_VALUE):
            self.assertNotIn(secret, text)


class TestJsonErrors(JsonErrorBase):
    def test_ambiguous_key_lists_the_files(self) -> None:
        self._encrypt("tail: other\n", "other.yml")
        code, out, err = self._main("update", "--json", "-p", str(self.password), "tail", "v")
        self.assertEqual(code, 6)
        record = self._error(out)
        self.assertEqual(record["code"], "ambiguous_key")
        self.assertEqual(sorted(record["files"]), ["other.yml", "secrets.yml"])
        self.assertIn("is in 2 files", record["error"])
        # The failure is reported once, on stdout; stderr has no prose copy.
        self.assertNotIn("Error:", err)
        self._no_secret(out + err)

    def test_missing_key(self) -> None:
        code, out, err = self._main("update", "--json", "-p", str(self.password), "nope", "v")
        self.assertEqual(code, 5)
        record = self._error(out)
        self.assertEqual((record["code"], record["files"]), ("key_not_found", []))
        self._no_secret(out + err)

    def test_missing_key_with_an_unreadable_file_is_not_key_not_found(self) -> None:
        # A script that creates the key on key_not_found must not when a file it
        # could not read may hold the key.
        (self.directory / "other.yml").write_bytes(_vault("another-password").encrypt(b"x: 1\n"))
        code, out, _ = self._main("update", "--json", "-p", str(self.password), "nope", "v")
        self.assertEqual(code, 1)
        record = self._error(out)
        self.assertEqual((record["code"], record["files"]), ("error", ["other.yml"]))

    def test_no_password_source(self) -> None:
        with mock.patch.object(vault_secrets, "fallback_password_file", return_value=None):
            code, out, err = self._main("update", "--json", "tail", "v")
        self.assertEqual(code, 3)
        self.assertEqual(self._error(out)["code"], "no_password")
        self.assertNotIn("Error:", err)

    def test_prompt_without_a_terminal_is_no_password(self) -> None:
        with mock.patch.object(vault_secrets, "_can_prompt", return_value=False):
            code, out, _ = self._main("set", "--json", "-J", "secrets.yml", "tail")
        self.assertEqual(code, 3)
        self.assertEqual(self._error(out)["code"], "no_password")

    def test_file_open_in_a_session(self) -> None:
        (self.directory / "secrets.yml.pilfer-open").touch()
        for argv in (("update", "tail"), ("set", "secrets.yml", "tail")):
            with self.subTest(argv=argv[0]):
                code, out, _ = self._main(argv[0], "--json", "-p", str(self.password), *argv[1:])
                self.assertEqual(code, 4)
                record = self._error(out)
                self.assertEqual(record["code"], "session_open")
                self.assertEqual(len(record["files"]), 1)
                self.assertTrue(record["files"][0].endswith("secrets.yml"))

    def test_without_json_the_error_is_prose_on_stderr(self) -> None:
        self._encrypt("tail: other\n", "other.yml")
        code, out, err = self._main("update", "-p", str(self.password), "tail", "v")
        self.assertEqual((code, out), (6, ""))
        self.assertIn("Error: tail is in 2 files", err)

    def test_find_keys_keeps_exit_2_and_ends_with_the_error_line(self) -> None:
        (self.directory / "other.yml").write_bytes(_vault("another-password").encrypt(b"x: 1\n"))
        code, out, err = self._find("--json", "tail")
        self.assertEqual(code, 2)
        lines = self._json_lines(out)
        self.assertEqual([line["file"] for line in lines[:-1]], ["secrets.yml"])
        record = self._error(out)
        self.assertEqual((record["code"], record["files"]), ("error", ["other.yml"]))
        self.assertIn("could not be read", record["error"])
        # The per-file reason stays on stderr.
        self.assertIn("other.yml", err)
        self._no_secret(out + err)

    def test_find_keys_unreadable_with_no_match_still_ends_with_the_error_line(self) -> None:
        (self.directory / "other.yml").write_bytes(_vault("another-password").encrypt(b"x: 1\n"))
        code, out, _ = self._find("--json", "nothing-matches-this")
        self.assertEqual(code, 2)
        self.assertEqual(len(self._json_lines(out)), 1)
        self.assertEqual(self._error(out)["files"], ["other.yml"])

    def test_find_keys_no_match_is_not_an_error(self) -> None:
        code, out, err = self._find("--json", "nothing-matches-this")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no key matched", err)

    def test_find_keys_no_password_is_exit_2_with_its_code(self) -> None:
        with mock.patch.object(vault_secrets, "fallback_password_file", return_value=None):
            code, out, _ = self._main("find-keys", "--json", "tail")
        self.assertEqual(code, 2)
        self.assertEqual(self._error(out)["code"], "no_password")

    def test_find_keys_text_view_is_unchanged(self) -> None:
        code, out, err = self._find("-E", "(")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("pilfer: invalid regular expression"), err)

    def test_status_error(self) -> None:
        Path("vaultedFileList.json").write_text("{not json", encoding="utf-8")
        code, out, err = self._main("status", "--json")
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(self._error(out)["code"], "error")

    def test_usage_error(self) -> None:
        code, out, err = self._main("update", "--json")
        self.assertEqual((code, err), (2, ""))
        record = self._error(out)
        self.assertEqual(record["code"], "usage")
        self.assertIn("KEY", record["error"])
        # Without --json argparse prints its usage on stderr, as before.
        code, out, err = self._main("update")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Usage:", err)

    def test_usage_error_does_not_echo_a_dashed_value(self) -> None:
        for argv in (
            ("update", "--json", "tail", "-x" + NEW_VALUE),
            ("set", "--json", "secrets.yml", "tail", "-" + NEW_VALUE),
        ):
            with self.subTest(argv=argv[0]):
                code, out, err = self._main(*argv)
                self.assertEqual(code, 2)
                self.assertEqual(self._error(out)["code"], "usage")
                self._no_secret(out + err)

    def test_a_json_flag_after_double_dash_is_a_value(self) -> None:
        # `set FILE KEY -- --json` stores the text --json; errors stay prose.
        code, out, err = self._main(
            "set", "-p", "missing-password-file", "nofile.yml", "k", "--", "--json"
        )
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Error:", err)


class TestJsonResults(JsonErrorBase):
    def test_update_prints_one_record_and_no_value(self) -> None:
        code, out, err = self._main(
            "update", "--json", "-p", str(self.password), "tail", "--", NEW_VALUE
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            self._json_lines(out),
            [
                {
                    "file": "secrets.yml",
                    "key": "tail",
                    "action": "updated",
                    "dry_run": False,
                    "value_checked": True,
                }
            ],
        )
        self._no_secret(out)
        self.assertEqual(self._plain()["tail"], NEW_VALUE)

    def test_update_dry_run_without_a_value(self) -> None:
        with self._no_value_read():
            code, out, err = self._main(
                "update", "--json", "--dry-run", "-p", str(self.password), "tail"
            )
        self.assertEqual(code, 0, err)
        record = self._json_lines(out)[0]
        self.assertEqual(
            (record["action"], record["dry_run"], record["value_checked"]),
            ("updated", True, False),
        )
        self.assertEqual(self.vault.read_bytes(), self.before)

    def test_set_records(self) -> None:
        code, out, err = self._main(
            "set", "--json", "--dry-run", "-p", str(self.password), "secrets.yml", "fresh", "x"
        )
        self.assertEqual(code, 0, err)
        record = self._json_lines(out)[0]
        self.assertEqual((record["action"], record["dry_run"]), ("added", True))
        code, out, err = self._main(
            "set", "--json", "-p", str(self.password), "secrets.yml", "tail", "done"
        )
        self.assertEqual(code, 0, err)
        record = self._json_lines(out)[0]
        self.assertEqual(
            record,
            {
                "file": "secrets.yml",
                "key": "tail",
                "action": "unchanged",
                "dry_run": False,
                "value_checked": True,
            },
        )


class TestCreateIsSet(JsonErrorBase):
    """`create` is another name for `set`, with every guard that keeps a value out of messages."""

    def _both(self, *args: str) -> list:
        results = []
        for name in ("set", "create"):
            self.vault.write_bytes(self.before)
            code, out, err = self._main(name, *args)
            results.append((code, out, err, self._plain()))
        return results

    def test_same_result_and_messages(self) -> None:
        pw = ("-p", str(self.password))
        for args, status in (
            ((*pw, "secrets.yml", "fresh", "x"), 0),
            ((*pw, "secrets.yml", "tail", "x"), 0),  # replaces, as set does
            (("--json", *pw, "secrets.yml", "tail", "x"), 0),
            (("--dry-run", *pw, "secrets.yml", "tail"), 0),
            ((*pw, "secrets.yml", "aws", "x"), 1),
            (("--json", *pw, "secrets.yml", "aws", "x"), 1),
            (("--json",), 2),
            (("--help",), 0),
        ):
            with self.subTest(args=args):
                with_set, with_create = self._both(*args)
                self.assertEqual(with_set[0] or 0, status)
                self.assertEqual(with_set, with_create)

    def test_a_value_that_looks_like_an_option_is_not_echoed(self) -> None:
        for args in (
            ("secrets.yml", "tail", "-" + NEW_VALUE),
            ("--json", "secrets.yml", "tail", "-" + NEW_VALUE),
            ("secrets.yml", "tail", "x", "-" + NEW_VALUE),
            ("secrets.yml", "tail", "-p" + NEW_VALUE),
        ):
            with self.subTest(args=args[:-1]):
                with_set, with_create = self._both(*args)
                self.assertEqual(with_create[0], 2)
                self.assertEqual(with_set, with_create)
                self._no_secret(with_create[1] + with_create[2])


class TestExitStatusContract(unittest.TestCase):
    def test_codes_are_documented_in_help(self) -> None:
        parser = _build_argument_parser()
        commands = parser._subparsers._group_actions[0].choices  # type: ignore[union-attr]
        for name in ("status", "find-keys", "set", "update", "delete"):
            text = " ".join(commands[name].format_help().split())
            with self.subTest(command=name):
                for code in EXIT_STATUS:
                    self.assertIn(code, text)

    def test_every_command_documents_its_exit_status(self) -> None:
        parser = _build_argument_parser()
        commands = parser._subparsers._group_actions[0].choices  # type: ignore[union-attr]
        for name in (
            "open",
            "close",
            "status",
            "find-keys",
            "get",
            "set",
            "update",
            "delete",
            "rekey",
        ):
            with self.subTest(command=name):
                self.assertIn("Exit status:", commands[name].format_help())

    def test_unknown_code_falls_back_to_error(self) -> None:
        self.assertEqual(PilferError("x", code="made_up").code, "error")


if __name__ == "__main__":
    unittest.main()
