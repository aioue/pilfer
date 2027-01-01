"""pilfer completion: the generated scripts parse, and the command only prints."""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Before anything imports ansible: see _ansible_isolation.
import _ansible_isolation  # noqa: F401

from pilfer.cli import _build_argument_parser, main

COMMANDS = (
    "open",
    "close",
    "find-keys",
    "get",
    "set",
    "create",
    "update",
    "delete",
    "rekey",
    "completion",
)


def _script(shell: str) -> str:
    import shtab

    return shtab.complete(_build_argument_parser(), shell=shell)


class CompletionScriptTests(unittest.TestCase):
    def _check(self, shell: str) -> None:
        script = _script(shell)
        for name in COMMANDS:
            self.assertIn(name, script)
        if shutil.which(shell) is None:
            self.skipTest(f"{shell} is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "script"
            path.write_text(script, encoding="utf-8")
            result = subprocess.run(
                [shell, "-n", str(path)], capture_output=True, text=True, check=False
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bash_script_parses(self):
        self._check("bash")

    def test_zsh_script_parses(self):
        self._check("zsh")


class CompletionCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = {"HOME": str(self.home), "SHELL": "/bin/fish"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["completion", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_prints_the_script_and_writes_nothing(self):
        code, out, _ = self._run("zsh")
        self.assertEqual(code, 0)
        self.assertEqual(out, _script("zsh") + "\n")
        self.assertEqual(list(self.home.iterdir()), [])

    def test_unsupported_shell_is_refused(self):
        code, out, err = self._run()  # $SHELL is fish
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("pilfer completion bash", err)

    def test_install_names_the_replacement_and_writes_nothing(self):
        for shell, target in (
            ("bash", "~/.local/share/bash-completion/completions/pilfer"),
            ("zsh", "~/.zfunc/_pilfer"),
        ):
            code, out, err = self._run(shell, "--install")
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn(f"pilfer completion {shell} > {target}", err)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_install_is_not_offered(self):
        for shell in ("bash", "zsh"):
            self.assertNotIn("--install", _script(shell))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            main(["completion", "--help"])
        self.assertIn("pilfer completion zsh >", out.getvalue())
        self.assertNotIn("--install", out.getvalue())


if __name__ == "__main__":
    unittest.main()
