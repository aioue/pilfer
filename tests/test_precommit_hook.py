"""hooks/pilfer-pre-commit: refuses a commit that carries an opened vault, and the docs embed it."""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
HOOK = os.path.join(REPO, "hooks", "pilfer-pre-commit")
VAULT = "$ANSIBLE_VAULT;1.1;AES256\n6162636465666768\n"
MARKED = 'db_password: "the-secret"  # pilfer:vault:0\n'


@unittest.skipUnless(shutil.which("git"), "needs git")
class PreCommitHookTests(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="pilfer-hook-test-")
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)
        # The developer's git config (signing, hooks path, templates) and any
        # GIT_* variable from an enclosing hook must not reach the test repo.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.invalid",
        )
        self.git("init", "-q")
        shutil.copy(HOOK, os.path.join(self.repo, ".git", "hooks", "pre-commit"))

    def git(self, *args):
        return subprocess.run(
            ["git", *args],
            cwd=self.repo,
            env=self.env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )

    def write(self, name: str, text: str) -> None:
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, name: str, text: str):
        self.write(name, text)
        self.assertEqual(self.git("add", "--", name).returncode, 0)
        return self.git("commit", "-q", "-m", "change")

    def test_plain_commit_passes(self):
        result = self.commit("site.yml", "- hosts: all\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_vault_staged_as_plaintext_is_refused(self):
        self.assertEqual(self.commit("group_vars/all/vault.yml", VAULT).returncode, 0)
        result = self.commit("group_vars/all/vault.yml", "db_password: x\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("group_vars/all/vault.yml was a vault", result.stderr)
        self.assertIn("pilfer close", result.stderr)

    def test_vault_staged_as_new_ciphertext_passes(self):
        self.assertEqual(self.commit("vault.yml", VAULT).returncode, 0)
        result = self.commit("vault.yml", VAULT + "6970717273747576\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_vault_with_a_non_ascii_name_is_refused(self):
        self.assertEqual(self.commit("clé.yml", VAULT).returncode, 0)
        result = self.commit("clé.yml", "db_password: x\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("clé.yml was a vault", result.stderr)

    def test_marker_is_refused_in_every_name_pilfer_opens_inline_values_in(self):
        # group_vars/all has no extension: the hook once looked only at .yml and .yaml.
        for name in ("vars.yml", "vars.YAML", "vars.json", "group_vars/all", "host_vars/.web"):
            with self.subTest(name=name):
                result = self.commit(name, MARKED)
                self.assertEqual(result.returncode, 1, name)
                self.assertIn(f"{name} still has # pilfer:vault: markers", result.stderr)
                self.git("rm", "-q", "--cached", "--", name)

    def test_marker_quoted_in_other_files_passes(self):
        # A README that shows the opened form, and a marker that does not end its line.
        self.write("README.md", MARKED)
        self.write("notes.txt", MARKED)
        self.write("vars.yml", "note: '# pilfer:vault:0 is the marker'\n")
        self.git("add", ".")
        result = self.git("commit", "-q", "-m", "docs")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_reports_every_file(self):
        self.assertEqual(self.commit("vault.yml", VAULT).returncode, 0)
        self.write("vault.yml", "db_password: x\n")
        self.write("group_vars/all", MARKED)
        self.git("add", ".")
        result = self.git("commit", "-q", "-m", "both")
        self.assertEqual(result.returncode, 1)
        self.assertIn("vault.yml was a vault", result.stderr)
        self.assertIn("group_vars/all still has", result.stderr)


class PreCommitHookFilesTests(unittest.TestCase):
    def test_the_hook_is_executable(self):
        # pre-commit's `language: script` runs the file itself.
        self.assertTrue(os.stat(HOOK).st_mode & stat.S_IXUSR)

    def test_the_framework_entry_names_the_hook(self):
        with open(os.path.join(REPO, ".pre-commit-hooks.yaml"), encoding="utf-8") as f:
            self.assertIn("entry: hooks/pilfer-pre-commit\n", f.read())

    def test_safety_doc_embeds_the_hook(self):
        # People copy the script from the doc, so the two must not drift.
        with open(HOOK, encoding="utf-8") as f:
            hook = f.read()
        with open(os.path.join(REPO, "docs", "safety.md"), encoding="utf-8") as f:
            self.assertIn(f"```sh\n{hook}```\n", f.read())


if __name__ == "__main__":
    unittest.main()
