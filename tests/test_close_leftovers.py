"""close must not publish a plaintext copy of a secret, nor report success over files it left.

A copy of an opened or edited value left elsewhere in the file (a comment,
another key) is refused unless the file already held it before open. A short
secret counts only as a whole token. A close that cannot delete what open
wrote exits non-zero.
"""

import os
import stat
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from test_pilfer_unified import ProjectDirTest, encrypt_string_yaml

from pilfer import inline as pilfer_inline

SECRET = b"super-secret-1"
NEW = "rotated-value-2"


class InlineCloseBase(ProjectDirTest):
    def _run(self, *args, confirm_delete: bool = False):
        extra = ["--include-encrypted-vars"] if args[0] == "open" else []
        if confirm_delete:
            extra.append("--confirm-delete")
        return self.run_pilfer(*args, *extra, "-p", "vault_pass")

    def _write_vars_file(self, *pairs) -> None:
        chunks = ["---\n", "plain_key: visible\n"]
        chunks += [encrypt_string_yaml(self.vault, name, value) for name, value in pairs]
        with open("group_vars.yml", "w", encoding="utf-8") as f:
            f.write("".join(chunks))

    def _stored(self) -> list[bytes]:
        with open("group_vars.yml", "rb") as f:
            return [
                self.vault.decrypt(span.ciphertext)
                for span in pilfer_inline.find_inline_vault_spans(f.read())
            ]

    def _edit(self, change) -> None:
        with open("group_vars.yml", encoding="utf-8") as f:
            text = f.read()
        with open("group_vars.yml", "w", encoding="utf-8") as f:
            f.write(change(text))

    def _open(self, *pairs, extra: str = "") -> None:
        self._write_vars_file(*pairs)
        if extra:
            with open("group_vars.yml", "a", encoding="utf-8") as f:
                f.write(extra)
        opened = self._run("open")
        self.assertEqual(opened.returncode, 0, opened.stderr)

    def _refused(self, result) -> None:
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("plaintext copy left", result.stderr)
        self.assertTrue(os.path.isfile("vaultedFileList.json"))
        for text in (result.stdout, result.stderr):
            self.assertNotIn(SECRET.decode(), text)
            self.assertNotIn(NEW, text)


class TestCopyLeftInFile(InlineCloseBase):
    def test_opened_value_copied_into_a_comment_is_refused(self) -> None:
        self._open(("db_password", SECRET))
        self._edit(lambda text: text + "# old password: super-secret-1\n")
        self._refused(self._run("close"))
        # Remove the copy and close goes through.
        self._edit(lambda text: text.replace("# old password: super-secret-1\n", ""))
        closed = self._run("close")
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertEqual(self._stored(), [SECRET])

    def test_new_value_copied_into_a_comment_is_refused(self) -> None:
        self._open(("db_password", SECRET))
        self._edit(lambda text: text.replace("super-secret-1", NEW) + f"# new one is {NEW}\n")
        result = self._run("close")
        self._refused(result)
        self.assertIn("new value", result.stderr)

    def test_copy_inside_a_longer_word_still_counts(self) -> None:
        self._open(("db_password", SECRET))
        self._edit(lambda text: text + "# xsuper-secret-1x\n")
        self._refused(self._run("close"))

    def test_copy_under_another_plain_key_is_refused(self) -> None:
        self._open(("db_password", SECRET))
        self._edit(lambda text: text + 'backup: "super-secret-1"\n')
        self._refused(self._run("close"))

    def test_a_copy_the_file_held_before_open_is_not_refused(self) -> None:
        # Plaintext before pilfer touched the file is not pilfer's to publish.
        self._open(("db_password", SECRET), extra="# shared with: super-secret-1\n")
        closed = self._run("close")
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertEqual(self._stored(), [SECRET])

    def test_the_same_secret_in_two_vault_values_is_fine(self) -> None:
        self._open(("db_password", SECRET), ("api_password", SECRET))
        closed = self._run("close")
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertEqual(self._stored(), [SECRET, SECRET])


class TestShortSecret(InlineCloseBase):
    def test_short_secret_inside_a_longer_token_is_not_a_copy(self) -> None:
        self._open(("pin", b"80"))
        self._edit(lambda text: text + "port: 8080\n")
        closed = self._run("close")
        self.assertEqual(closed.returncode, 0, closed.stderr)

    def test_short_secret_as_a_whole_token_is_a_copy(self) -> None:
        self._open(("pin", b"80"))
        self._edit(lambda text: text + "# old pin: 80\n")
        closed = self._run("close")
        self.assertEqual(closed.returncode, 1, closed.stderr)
        self.assertIn("plaintext copy left", closed.stderr)

    def test_deleted_short_secret_is_not_held_back_by_a_longer_token(self) -> None:
        # Was refused for ever as "marker missing, secret still present".
        self._open(("pin", b"80"))
        self._edit(
            lambda text: (
                "".join(
                    line for line in text.splitlines(keepends=True) if not line.startswith("pin:")
                )
                + "port: 8080\n"
            )
        )
        closed = self._run("close", confirm_delete=True)
        self.assertEqual(closed.returncode, 0, closed.stderr)

    def test_deleting_one_of_two_values_with_the_same_secret(self) -> None:
        # The kept copy is encrypted by this close, so it does not hold back the delete.
        self._open(("db_password", SECRET), ("api_password", SECRET))
        self._edit(
            lambda text: "".join(
                line
                for line in text.splitlines(keepends=True)
                if not line.startswith("api_password:")
            )
        )
        closed = self._run("close", confirm_delete=True)
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertEqual(self._stored(), [SECRET])


class TestCiphertextIsNotPlaintext(unittest.TestCase):
    def test_hex_inside_a_vault_body_is_not_a_copy(self) -> None:
        from ansible.parsing.vault import VaultLib, VaultSecret

        vault = VaultLib([("default", VaultSecret(b"throwaway"))])
        content = ("---\n" + encrypt_string_yaml(vault, "k", b"value")).encode()
        hex_line = content.splitlines()[-1].strip()
        for secret in (hex_line[:12], hex_line[:4]):
            with self.subTest(length=len(secret)):
                self.assertFalse(pilfer_inline.plaintext_copies_added(content, secret, None))
                self.assertTrue(
                    pilfer_inline.plaintext_copies_added(
                        content + b"# " + secret + b"\n", secret, None
                    )
                )


@unittest.skipIf(os.geteuid() == 0, "root ignores directory permissions")
class TestCloseCannotRemove(InlineCloseBase):
    def test_close_fails_when_it_cannot_delete_its_backups(self) -> None:
        self._open(("db_password", SECRET))
        backup_dirs = [
            dirpath for dirpath, _dirs, files in os.walk(".vault") if "encrypted" in files
        ]
        self.assertEqual(len(backup_dirs), 1)
        os.chmod(backup_dirs[0], stat.S_IRUSR | stat.S_IXUSR)
        self.addCleanup(os.chmod, backup_dirs[0], stat.S_IRWXU)
        closed = self._run("close")
        self.assertEqual(closed.returncode, 1, closed.stderr)
        self.assertIn("Vault files re-encrypted, but", closed.stderr)
        self.assertIn("could not be removed", closed.stderr)
        # The vault value itself is encrypted again.
        self.assertEqual(self._stored(), [SECRET])
        with open("group_vars.yml", "rb") as f:
            self.assertNotIn(SECRET, f.read())


if __name__ == "__main__":
    unittest.main()
