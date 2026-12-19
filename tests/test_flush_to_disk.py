"""flush_to_disk: the drive flush macOS needs, and plain fsync everywhere else."""

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Before anything imports ansible: see _ansible_isolation.
import _ansible_isolation  # noqa: F401

from pilfer import publish


class FlushToDiskTests(unittest.TestCase):
    def setUp(self):
        self.fd = self.enterContext(tempfile.TemporaryFile()).fileno()

    def test_plain_fsync_where_there_is_no_full_flush(self):
        with (
            mock.patch.object(publish, "_FULLFSYNC", None),
            mock.patch.object(publish.fcntl, "fcntl") as full,
            mock.patch.object(publish.os, "fsync") as plain,
        ):
            publish.flush_to_disk(self.fd)
        full.assert_not_called()
        plain.assert_called_once_with(self.fd)

    def test_full_flush_replaces_fsync(self):
        with (
            mock.patch.object(publish, "_FULLFSYNC", 51),
            mock.patch.object(publish.fcntl, "fcntl") as full,
            mock.patch.object(publish.os, "fsync") as plain,
        ):
            publish.flush_to_disk(self.fd)
        full.assert_called_once_with(self.fd, 51)
        plain.assert_not_called()

    def test_falls_back_when_the_filesystem_refuses_the_full_flush(self):
        # SMB and exFAT refuse F_FULLFSYNC; every write would otherwise fail there.
        with (
            mock.patch.object(publish, "_FULLFSYNC", 51),
            mock.patch.object(publish.fcntl, "fcntl", side_effect=OSError(45, "not supported")),
            mock.patch.object(publish.os, "fsync") as plain,
        ):
            publish.flush_to_disk(self.fd)
        plain.assert_called_once_with(self.fd)

    def test_an_io_error_is_raised(self):
        with (
            mock.patch.object(publish, "_FULLFSYNC", 51),
            mock.patch.object(publish.fcntl, "fcntl", side_effect=OSError(5, "I/O error")),
            mock.patch.object(publish.os, "fsync", side_effect=OSError(5, "I/O error")),
            self.assertRaises(OSError),
        ):
            publish.flush_to_disk(self.fd)

    @unittest.skipUnless(sys.platform == "darwin", "F_FULLFSYNC is macOS only")
    def test_macos_uses_the_full_flush_on_files_and_directories(self):
        self.assertIsNotNone(publish._FULLFSYNC)
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "vault.yml")
            with mock.patch.object(publish.os, "fsync") as plain:
                publish.write_atomic(target, b"data")
            # Both the file and its directory took the full flush on this filesystem.
            plain.assert_not_called()
            with open(target, "rb") as f:
                self.assertEqual(f.read(), b"data")


if __name__ == "__main__":
    unittest.main()
