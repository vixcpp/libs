"""Check the published-package lockfile assertions without Registry access."""

from pathlib import Path
import tempfile
import unittest

from verify import verify_lockfile


class RegistryLockfileTests(unittest.TestCase):
    def test_exact_registry_identity_and_content_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vix.lock"
            valid = '''format = 1
[[roots]]
alias = "google"
declared = { source = "registry", registry = "vix", publisher = "libs", name = "googletest", exact = "1.17.0" }
node = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[nodes]]
id = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
source = "registry"
registry = "vix"
publisher = "libs"
name = "googletest"
version = "1.17.0"
digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
'''
            path.write_text(valid)
            verify_lockfile(path, "google", "1.17.0")
            path.write_text(path.read_text().replace('version = "1.17.0"', 'version = "1.18.0"'))
            with self.assertRaisesRegex(RuntimeError, "unexpected package version"):
                verify_lockfile(path, "google", "1.17.0")
            path.write_text(valid.replace("sha256:" + "b" * 64, "sha256:bad"))
            with self.assertRaisesRegex(RuntimeError, "canonical content digest"):
                verify_lockfile(path, "google", "1.17.0")

    def test_missing_lockfile_is_not_a_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, "did not create a lockfile"):
                verify_lockfile(Path(temporary) / "vix.lock", "google", "1.17.0")


if __name__ == "__main__":
    unittest.main()
