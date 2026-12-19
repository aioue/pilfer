"""pilfer status, --dry-run and unchanged-value skipping for set and update."""

import contextlib
import io
import json
import os
import shutil
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from test_find_keys import INLINE_SECRET, NESTED, SECRETS, FindKeysBase

from pilfer import session as pilfer_session
from pilfer import vault_secrets
from pilfer.errors import rel_path
from pilfer.vault_set import DRY_RUN_UNCHECKED


class TestStatus(FindKeysBase):
    def _status(self, *args: str):
        return self._main("status", *args)

    def test_no_session(self) -> None:
        code, out, err = self._status()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("No session open", out)
        code, out, _ = self._status("--json")
        self.assertEqual(
            (code, json.loads(out)),
            (
                0,
                {
                    "open": False,
                    "incomplete": False,
                    "orphaned": False,
                    "root": None,
                    "files": [],
                    "elsewhere": [],
                },
            ),
        )

    def test_backups_without_a_session_list_are_reported_as_orphaned(self) -> None:
        self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)
        os.unlink(pilfer_session.temp_vault_file_list_path)
        code, out, err = self._status()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("No session list", out)
        self.assertIn("pilfer open", out)
        self.assertNotIn("No session open.", out)
        code, out, _ = self._status("--json")
        report = json.loads(out)
        self.assertEqual((code, report["open"], report["orphaned"]), (0, False, True))

    def test_lists_files_that_hold_plaintext_without_values(self) -> None:
        self._inline()
        self.assertEqual(
            self._main("open", "-p", str(self.password), "--include-encrypted-vars")[0], 0
        )
        code, out, err = self._status()
        self.assertEqual(code, 0, err)
        self.assertIn("Session open: 2 files", out.splitlines()[0])
        self.assertIn("secrets.yml  (whole-file)", out)
        self.assertIn("inline.yml  (inline)", out)
        _, out, _ = self._status("--json")
        report = json.loads(out)
        self.assertEqual((report["open"], report["incomplete"]), (True, False))
        self.assertEqual(
            sorted((f["file"], f["kind"]) for f in report["files"]),
            [("inline.yml", "inline"), ("secrets.yml", "file")],
        )
        self.assertNotIn(INLINE_SECRET, out)
        self.assertNotIn(SECRETS[0], out)
        self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)
        self.assertIn("No session open", self._status()[1])

    def test_long_leading_whitespace_before_the_header_is_still_ciphertext(self) -> None:
        # More than the old 256-byte read: the entry was misreported as plaintext.
        padded = self.directory / "padded.yml"
        padded.write_bytes(b" " * 1000 + self.vault.read_bytes())
        self._session({"kind": "file", "path": str(padded)})
        code, out, err = self._status("--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(
            json.loads(out),
            {
                "open": True,
                "incomplete": True,
                "orphaned": False,
                "root": os.getcwd(),
                "files": [],
                "elsewhere": [],
            },
        )

    def test_interrupted_open_is_incomplete(self) -> None:
        # open lists its targets before decrypting any; killed there, all still ciphertext.
        (self.directory / "vaultedFileList.json").write_text(
            json.dumps({"version": 1, "entries": [{"kind": "file", "path": "secrets.yml"}]})
        )
        code, out, _ = self._status("--json")
        self.assertEqual(
            (code, json.loads(out)),
            (
                0,
                {
                    "open": True,
                    "incomplete": True,
                    "orphaned": False,
                    "root": os.getcwd(),
                    "files": [],
                    "elsewhere": [],
                },
            ),
        )
        self.assertIn("incomplete", self._status()[1])

    def test_damaged_session_list_exits_2(self) -> None:
        (self.directory / "vaultedFileList.json").write_text("not json")
        code, out, err = self._status()
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("pilfer:"), err)

    def test_session_entry_without_a_path_is_reported_as_damaged(self) -> None:
        # Valid JSON with a bad entry must name the damaged list, not leak a KeyError.
        session = {"version": pilfer_session.SESSION_VERSION, "entries": [{"kind": "file"}]}
        (self.directory / "vaultedFileList.json").write_text(json.dumps(session))
        code, out, err = self._status()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is damaged", err)
        self.assertIn("To recover", err)
        self.assertNotIn("'path'", err)
        code, _, err = self._main("close", "-p", str(self.password))
        self.assertEqual(code, 1)
        self.assertIn("is damaged", err)
        self.assertIn("To recover", err)
        self.assertNotIn("'path'", err)


class TestDryRun(FindKeysBase):
    def _snapshot(self):
        stat = self.vault.stat()
        return self.vault.read_bytes(), stat.st_mtime_ns

    def test_dry_run_previews_set_and_update_and_writes_nothing(self) -> None:
        inline = self._inline()
        before = inline.read_bytes()
        snapshot = self._snapshot()
        pw = ("-p", str(self.password))
        base = ("set", "--dry-run", *pw, "secrets.yml")
        with self._no_value_read():
            for key, expected in (
                ("aws.prod.secret_key", "would update aws.prod.secret_key in secrets.yml"),
                ("brand.new", "would add brand.new in secrets.yml"),
            ):
                code, out, err = self._main(*base, key)
                self.assertEqual((code, out.splitlines()[0], err), (0, expected, ""))
            # No VALUE: stdin is not read, and the output says the value went unchecked.
            self.assertEqual(self._main(*base, "brand.new")[1].splitlines()[-1], DRY_RUN_UNCHECKED)
            code, out, err = self._main("update", "--dry-run", *pw, "aws.prod.secret_key")
            self.assertEqual(
                (code, out.splitlines()[0]),
                (0, "would update aws.prod.secret_key in secrets.yml"),
                err,
            )
            code, out, err = self._main(
                "update", "--dry-run", *pw, "--include-encrypted-vars", "api.token"
            )
            self.assertEqual(
                (code, out.splitlines()[0]), (0, "would update api.token in inline.yml"), err
            )
        # A value on the command line is checked: an empty one is refused, one
        # already stored is reported unchanged.
        code, _, err = self._main(*base, "brand.new", "")
        self.assertEqual(code, 1)
        self.assertIn("empty value", err)
        code, out, err = self._main(*base, "brand.new", "fine")
        self.assertEqual((code, out.splitlines()[0]), (0, "would add brand.new in secrets.yml"))
        self.assertIn("visible in ps", err)
        code, out, _ = self._main(*base, "tail", "done")
        self.assertEqual((code, out.splitlines()[0]), (0, "unchanged tail in secrets.yml"))
        self.assertEqual(self._snapshot(), snapshot)
        self.assertEqual(inline.read_bytes(), before)

    def test_dry_run_refuses_what_a_real_run_refuses(self) -> None:
        snapshot = self._snapshot()
        pw = ("-p", str(self.password))
        for target, key in (("nope.yml", "a"), ("secrets.yml", "a..b"), ("secrets.yml", "tail.x")):
            with self.subTest(target=target, key=key):
                self.assertEqual(self._main("set", "--dry-run", *pw, target, key)[0], 1)
        self.assertEqual(self._main("open", *pw)[0], 0)
        code, _, err = self._main("set", "--dry-run", *pw, "secrets.yml", "tail")
        self.assertEqual(code, 4)
        self.assertIn("open in a pilfer session", err)
        self.assertEqual(self._main("close", *pw)[0], 0)
        self.assertEqual(self.vault.read_bytes(), snapshot[0])
        self._encrypt("tail: other\n", "other.yml")
        for key, text, status in (("nope.key", "not found", 5), ("tail", "--file", 6)):
            with self.subTest(key=key):
                code, _, err = self._main("update", "--dry-run", *pw, key)
                self.assertEqual(code, status)
                self.assertIn(text, err)
        self.assertEqual(self.vault.read_bytes(), snapshot[0])


class TestUnchanged(FindKeysBase):
    def _same_value_leaves_the_file(self, path, argv, expected_line) -> None:
        before = path.read_bytes()
        os.utime(path, ns=(1_000_000_000, 1_000_000_000))
        code, out, err = self._main(*argv)
        self.assertEqual((code, out.splitlines()[0]), (0, expected_line), err)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(path.stat().st_mtime_ns, 1_000_000_000)

    def test_set_and_update_skip_a_value_already_stored(self) -> None:
        base = ("-p", str(self.password))
        self._same_value_leaves_the_file(
            self.vault,
            ("set", *base, "secrets.yml", "tail", "done"),
            "unchanged tail in secrets.yml",
        )
        self._same_value_leaves_the_file(
            self.vault, ("update", *base, "tail", "done"), "unchanged tail in secrets.yml"
        )

    def test_unsafe_tag_counts_as_part_of_the_value(self) -> None:
        text = "plain: !unsafe 'a{{b'\nother: v\n"
        path = self._encrypt(text, "tagged.yml")
        base = ("-p", str(self.password))
        self._same_value_leaves_the_file(
            path, ("set", *base, "tagged.yml", "plain", "a{{b"), "unchanged plain in tagged.yml"
        )
        # Same text, different representation: a plain value that now needs !unsafe is a change.
        path = self._encrypt("plain: 'a{{b'\n", "plain.yml")
        code, out, _ = self._main("set", *base, "plain.yml", "plain", "a{{b")
        self.assertEqual((code, out.split()[0]), (0, "updated"))
        self.assertIn(b"!unsafe", self._view_text(path))

    def _view_text(self, path) -> bytes:
        from test_vault_set import _vault

        return _vault().decrypt(path.read_bytes())

    def test_inline_value_already_stored_is_skipped_and_other_values_are_not(self) -> None:
        inline = self._inline()
        base = ("update", "-p", str(self.password), "--include-encrypted-vars")
        self._same_value_leaves_the_file(
            inline, (*base, "api.token", INLINE_SECRET), "unchanged api.token in inline.yml"
        )
        code, out, _ = self._main(*base, "api.token", "different")
        self.assertEqual((code, out.split()[0]), (0, "updated"))


class TestNoTerminal(FindKeysBase):
    def test_empty_stdin_names_the_alternative(self) -> None:
        stdin = io.TextIOWrapper(io.BytesIO(b""))
        with mock.patch.object(sys, "stdin", stdin):
            code, _, err = self._main("update", "-p", str(self.password), "tail")
        self.assertEqual(code, 1)
        self.assertIn("Pipe the value on stdin", err)
        self._assert_untouched()

    def test_prompt_without_a_terminal_names_password_file_options(self) -> None:
        with mock.patch.object(vault_secrets, "_can_prompt", return_value=False):
            for argv in (
                ("set", "-J", "secrets.yml", "tail"),
                ("update", "--vault-id", "x@prompt", "tail"),
            ):
                with self.subTest(argv=argv):
                    code, _, err = self._main(*argv)
                    self.assertEqual(code, 3)
                    self.assertIn("-p FILE or --vault-id LABEL@FILE", err)
        self._assert_untouched()

    def test_prompt_is_allowed_with_a_terminal(self) -> None:
        stdin = mock.Mock()
        stdin.isatty.return_value = True
        with mock.patch.object(sys, "stdin", stdin):
            self.assertTrue(vault_secrets._can_prompt())

    def test_rekey_confirmation_needs_a_terminal_or_yes(self) -> None:
        from pilfer.errors import PilferError
        from pilfer.rekey import _confirm_rekey

        _confirm_rekey(True, action="x")
        with mock.patch.object(sys, "stdin", io.StringIO("REKEY\n")):
            with self.assertRaisesRegex(PilferError, "pass --yes"):
                _confirm_rekey(False, action="x")
        stdin = mock.Mock()
        stdin.isatty.return_value = True
        with (
            mock.patch.object(sys, "stdin", stdin),
            mock.patch("builtins.input", return_value="REKEY"),
        ):
            _confirm_rekey(False, action="x")


class TestSessionsAcrossDirectories(FindKeysBase):
    """A session is found from a subdirectory, and files another session left open are not hidden."""

    CHILD_SECRET = "child-secret-do-not-print"

    def setUp(self) -> None:
        super().setUp()
        self.root = os.getcwd()
        (self.directory / "roles" / "web").mkdir(parents=True)
        self.child_file = self._encrypt(f"child_key: {self.CHILD_SECRET}\n", "roles/web/vault.yml")

    @contextlib.contextmanager
    def _in(self, subdir: str):
        previous = os.getcwd()
        os.chdir(self.directory / subdir)
        try:
            yield
        finally:
            os.chdir(previous)

    def _open(self, subdir: str = ".") -> None:
        with self._in(subdir):
            self.assertEqual(self._main("open", "-p", str(self.password))[0], 0)

    def test_status_from_a_subdirectory_of_an_open_session(self) -> None:
        self._open()
        with self._in("roles/web"):
            code, out, err = self._status()
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(
                out.splitlines()[0],
                "Session open in ../..: 2 files hold plaintext. "
                "Run 'pilfer close' there to re-encrypt them.",
            )
            self.assertIn("  vault.yml  (whole-file)", out)
            self.assertIn("  ../../secrets.yml  (whole-file)", out)
            self.assertNotIn("No session open", out)
            report = json.loads(self._status("--json")[1])
            self.assertEqual((report["open"], report["root"]), (True, self.root))
            self.assertEqual(
                sorted(item["file"] for item in report["files"]),
                ["../../secrets.yml", "vault.yml"],
            )
            self.assertEqual((report["elsewhere"], report["orphaned"]), ([], False))
            self.assertNotIn(self.CHILD_SECRET, out)

    def _status(self, *args: str):
        return self._main("status", *args)

    def test_status_from_a_parent_of_a_session_opened_in_a_child(self) -> None:
        self._open("roles/web")
        code, out, err = self._status()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(
            out.splitlines()[0],
            "Session open in roles/web: 1 file under this directory holds plaintext. "
            "Run 'pilfer close' there.",
        )
        self.assertIn("  roles/web/vault.yml", out)
        self.assertNotIn("No session open", out)
        report = json.loads(self._status("--json")[1])
        self.assertEqual((report["open"], report["root"], report["orphaned"]), (False, None, False))
        self.assertEqual(
            report["elsewhere"],
            [{"file": "roles/web/vault.yml", "root": os.path.join(self.root, "roles", "web")}],
        )

    def test_status_with_an_ownerless_sidecar_is_orphaned(self) -> None:
        sidecar = self.directory / "roles" / "web" / "vault.yml.pilfer-open"
        sidecar.write_text(json.dumps({"kind": "file", "path": str(self.child_file)}))
        code, out, err = self._status()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("No session list, but 1 file was left open", out)
        self.assertIn("  roles/web/vault.yml", out)
        self.assertNotIn("No session open", out)
        report = json.loads(self._status("--json")[1])
        self.assertEqual(
            (report["open"], report["orphaned"], report["elsewhere"]),
            (False, True, [{"file": "roles/web/vault.yml", "root": None}]),
        )

    def test_status_restores_the_working_directory(self) -> None:
        self._open()
        with self._in("roles/web"):
            before = os.getcwd()
            self._status()
            self.assertEqual(os.getcwd(), before)

    def test_close_names_the_directory_of_the_session(self) -> None:
        self._open()
        with self._in("roles/web"):
            code, _, err = self._main("close", "-p", str(self.password))
            self.assertEqual(code, 7)
            self.assertIn(
                "No session in this directory; one is open in ../..: run 'pilfer close' there.",
                err,
            )
        self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)
        self._open("roles/web")
        code, _, err = self._main("close", "-p", str(self.password))
        self.assertEqual(code, 7)
        self.assertIn(
            "No session in this directory; one is open in roles/web: run 'pilfer close' there.",
            err,
        )
        self.assertTrue((self.child_file.parent / "vaultedFileList.json").exists())

    def test_close_with_no_session_anywhere(self) -> None:
        code, _, err = self._main("close", "-p", str(self.password))
        self.assertEqual(code, 7)
        self.assertIn("No session open. Run 'pilfer open' first.", err)

    def test_open_from_a_parent_names_the_session_in_the_child(self) -> None:
        self._open("roles/web")
        code, _, err = self._main("open", "-p", str(self.password))
        self.assertEqual(code, 4)
        self.assertIn(
            "A session is open in roles/web and holds roles/web/vault.yml; "
            "run 'pilfer close' there first.",
            err,
        )
        self.assertNotIn("Orphaned", err)
        self.assertEqual(self.vault.read_bytes(), self.before)

    def test_find_keys_lists_a_file_open_in_a_child_session_and_update_refuses_it(self) -> None:
        self._open("roles/web")
        code, out, err = self._find("child_key")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.strip(), "roles/web/vault.yml: child_key  (open)")
        code, out, err = self._main("update", "-p", str(self.password), "child_key", "new-value")
        self.assertEqual((code, out), (4, ""))
        self.assertIn("is open in a pilfer session; run 'pilfer close' first", err)
        code, _, err = self._main("get", "-p", str(self.password), "--show", "child_key")
        self.assertEqual(code, 4)
        self.assertIn("is open in a pilfer session", err)
        self.assertEqual(
            self._main("close", "-p", str(self.password))[0], 7
        )  # the session is below: nothing here to close
        with self._in("roles/web"):
            self.assertEqual(self._main("close", "-p", str(self.password))[0], 0)

    def test_update_with_a_named_file_open_in_another_session_refuses(self) -> None:
        self._open("roles/web")
        argv = ("-p", str(self.password), "--file", "roles/web/vault.yml", "child_key", "new")
        code, _, err = self._main("update", *argv)
        self.assertEqual(code, 4)
        self.assertIn("is open in a pilfer session; run 'pilfer close' first", err)


class TestSessionBookkeeping(FindKeysBase):
    """What close does with an emptied file, a lost .vault/ and a renamed file."""

    def _pw(self) -> tuple[str, str]:
        return ("-p", str(self.password))

    def test_emptied_whole_file_vault_is_refused(self) -> None:
        self.assertEqual(self._main("open", *self._pw())[0], 0)
        self.vault.write_bytes(b"")
        code, _, err = self._main("close", *self._pw())
        self.assertEqual(code, 1)
        # The warning block prints one sentence per paragraph.
        self.assertIn("secrets.yml is empty.", err)
        self.assertIn("Put its content back, or delete the file and run 'pilfer close", err)
        self.assertEqual(self.vault.read_bytes(), b"")
        self.assertTrue(os.path.exists("vaultedFileList.json"))
        self.assertTrue(os.path.exists("secrets.yml.pilfer-open"))
        # Putting the content back closes it.
        self.vault.write_text(NESTED, encoding="utf-8")
        self.assertEqual(self._main("close", *self._pw())[0], 0)
        self.assertEqual(self._plain()["tail"], "done")

    def test_vault_that_was_empty_when_opened_still_closes(self) -> None:
        empty = self._encrypt("", "empty.yml")
        before = empty.read_bytes()
        self.assertEqual(self._main("open", *self._pw())[0], 0)
        self.assertEqual(empty.read_bytes(), b"")
        code, _, err = self._main("close", *self._pw())
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(empty.read_bytes(), before)

    def _lose_vault_dir(self) -> None:
        shutil.rmtree(
            pilfer_session.temp_hidden_encrypted_copies_directory_path, ignore_errors=True
        )

    def test_lost_vault_dir_with_files_encrypted_again_closes(self) -> None:
        inline = self._inline()
        inline_before = inline.read_bytes()
        argv = ("--include-encrypted-vars", *self._pw())
        self.assertEqual(self._main("open", *argv)[0], 0)
        self._lose_vault_dir()
        self.vault.write_bytes(self.before)
        inline.write_bytes(inline_before)
        code, out, _ = self._main("status")
        self.assertIn("no files hold plaintext", out)
        code, out, err = self._main("close", *self._pw())
        self.assertEqual((code, err), (0, ""))
        self.assertIn("secrets.yml is encrypted again and its .vault backup is gone", out)
        self.assertIn("inline.yml is encrypted again and its .vault backup is gone", out)
        self.assertEqual(
            (self.vault.read_bytes(), inline.read_bytes()), (self.before, inline_before)
        )
        self.assertFalse(os.path.exists("vaultedFileList.json"))
        self.assertFalse(os.path.exists("secrets.yml.pilfer-open"))
        self.assertFalse(os.path.exists("inline.yml.pilfer-open"))
        self.assertIn("No session open", self._main("status")[1])

    def test_lost_vault_dir_with_plaintext_still_on_disk_keeps_the_session(self) -> None:
        inline = self._inline()
        argv = ("--include-encrypted-vars", *self._pw())
        self.assertEqual(self._main("open", *argv)[0], 0)
        # Only the inline file loses its backup: the other still proves the password.
        shutil.rmtree(pilfer_session.backup_dir_for(os.path.abspath("inline.yml")))
        code, _, err = self._main("close", *self._pw())
        self.assertEqual(code, 1)
        self.assertIn("The .vault backup of inline.yml is gone, so close cannot re-encrypt it", err)
        self.assertIn("Otherwise restore it from git.", err)
        self.assertNotIn("could not read backup", err)
        self.assertNotIn(INLINE_SECRET, err)
        self.assertEqual(self.vault.read_bytes(), self.before)  # the other file did close
        self.assertIn(INLINE_SECRET, inline.read_text())
        self.assertTrue(os.path.exists("vaultedFileList.json"))
        # Now nothing has a backup at all.
        self._lose_vault_dir()
        code, _, err = self._main("close", *self._pw())
        self.assertEqual(code, 1)
        self.assertIn("The .vault backup of inline.yml is gone", err)
        self.assertNotIn("No .vault backup left", err)
        self.assertTrue(os.path.exists("vaultedFileList.json"))

    def test_renamed_while_open_says_to_move_it_back(self) -> None:
        self.assertEqual(self._main("open", *self._pw())[0], 0)
        os.rename("secrets.yml", "renamed.yml")
        code, _, err = self._main("close", *self._pw())
        self.assertEqual(code, 1)
        self.assertIn("secrets.yml is gone: it was deleted or moved while open.", err)
        self.assertIn("move it back and run 'pilfer close' again: the copy at the new name", err)
        self.assertIn("is plaintext, and close does not encrypt it.", err)
        code, out, _ = self._main("close", "--confirm-delete", *self._pw())
        self.assertEqual(code, 0)
        self.assertIn("Dropped secrets.yml from the session (the file is gone).", out)
        self.assertIn("still plaintext", out)

    def test_messages_show_paths_relative_to_the_current_directory(self) -> None:
        here = os.getcwd()
        self.assertEqual(self._main("open", *self._pw())[0], 0)
        self.vault.write_text(NESTED + "extra: 1\n", encoding="utf-8")
        code, out, err = self._main("close", *self._pw())
        self.assertEqual(code, 0)
        self.assertIn("Re-encrypting modified file: secrets.yml", out)
        self.assertNotIn(here, out + err)
        self.assertEqual(rel_path(os.path.join(here, "a", "b.yml")), os.path.join("a", "b.yml"))
        outside = os.path.join(os.path.dirname(here), "other.yml")
        self.assertEqual(rel_path(outside), outside)
        self.assertEqual(rel_path("already/relative"), "already/relative")


if __name__ == "__main__":
    unittest.main()
