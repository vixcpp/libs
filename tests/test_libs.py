"""Generic Vix Libraries integrity and acquisition regression tests."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import os
from pathlib import Path
import socketserver
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
import json
import zipfile


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "libs.py"
SPEC = importlib.util.spec_from_file_location("vix_libraries", MODULE_PATH)
libs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(libs)


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_operation_directories_retry_collisions_without_long_paths(self):
        values = [mock.Mock(hex="a" * 32), mock.Mock(hex="a" * 32), mock.Mock(hex="b" * 32)]
        with mock.patch.object(libs.uuid, "uuid4", side_effect=values):
            first = libs.new_operation(self.root)
            second = libs.new_operation(self.root)
        self.assertNotEqual(first, second)
        self.assertEqual(len(first.name), 16)
        self.assertEqual(len(second.name), 16)

    def test_tree_digest_is_stable_across_copy_and_timestamp(self):
        source = self.root / "source"
        source.mkdir()
        (source / "include").mkdir()
        file = source / "include" / "api.hpp"
        file.write_bytes(b"one\n")
        first = libs.tree_digest(source)
        os.utime(file, (1, 1))
        self.assertEqual(first, libs.tree_digest(source))
        copy = self.root / "copy"
        import shutil
        shutil.copytree(source, copy)
        self.assertEqual(first, libs.tree_digest(copy))
        file.write_bytes(b"two\n")
        os.utime(file, (1, 1))
        self.assertNotEqual(first, libs.tree_digest(source))

    def test_tree_digest_tracks_executable_mode_and_symlink_target(self):
        source = self.root / "source"
        source.mkdir()
        script = source / "script"
        script.write_bytes(b"exit 0\n")
        baseline = libs.tree_digest(source)
        if os.name == "nt":
            self.assertNotEqual(baseline, libs.tree_digest(source, {"script"}))
        else:
            script.chmod(0o755)
            self.assertNotEqual(baseline, libs.tree_digest(source))
        (source / "link").symlink_to("script")
        linked = libs.tree_digest(source)
        (source / "link").unlink()
        (source / "other").write_bytes(b"exit 0\n")
        (source / "link").symlink_to("other")
        self.assertNotEqual(linked, libs.tree_digest(source))
        (source / "link").unlink()
        (source / "link").symlink_to("../outside")
        with self.assertRaises(libs.LibraryError):
            libs.tree_digest(source)

    def test_transferred_executable_modes_survive_windows_mode_loss(self):
        source = self.root / "source"
        source.mkdir()
        script = source / "script.py"
        script.write_bytes(b"print(42)\n")
        with mock.patch.object(libs, "WINDOWS", True):
            expected = libs.tree_digest(source, {"script.py"})
            self.assertEqual(libs.tree_digest(source, {"script.py"}), expected)
            self.assertNotEqual(libs.tree_digest(source, set()), expected)

    def test_tree_digest_rejects_case_collisions_and_special_files(self):
        source = self.root / "source"
        source.mkdir()
        (source / "Case").write_text("a")
        (source / "case").write_text("b")
        same_file = (source / "Case").samefile(source / "case")
        if same_file:
            self.assertEqual(libs.portable_key("Case"), libs.portable_key("case"))
        else:
            with self.assertRaises(libs.LibraryError):
                libs.tree_digest(source)
        (source / "case").unlink()
        if not same_file:
            (source / "Case").unlink()
        with self.assertRaises(libs.LibraryError):
            libs.safe_parts("aux.txt")

    def archive(self, entries: list[tuple[str, bytes, str]]) -> Path:
        archive = self.root / "source.tar"
        with tarfile.open(archive, "w") as stream:
            for name, data, kind in entries:
                info = tarfile.TarInfo(name)
                info.mode = 0o644
                if kind == "file":
                    info.size = len(data)
                    stream.addfile(info, io.BytesIO(data))
                elif kind == "link":
                    info.type = tarfile.SYMTYPE
                    info.linkname = data.decode()
                    stream.addfile(info)
                elif kind == "hardlink":
                    info.type = tarfile.LNKTYPE
                    info.linkname = data.decode()
                    stream.addfile(info)
        return archive

    def test_archive_rejects_traversal_links_and_hardlinks(self):
        for index, entries in enumerate([
            [("../escape", b"x", "file")],
            [("/absolute", b"x", "file")],
            [("safe", b"../outside", "link")],
            [("link", b"folder", "link"), ("link/file", b"x", "file")],
            [("hard", b"safe", "hardlink")],
            [("A", b"x", "file"), ("a", b"y", "file")],
            [("dir/../escape", b"x", "file")],
        ]):
            with self.subTest(index=index):
                archive = self.archive(entries)
                with self.assertRaises(libs.LibraryError):
                    libs.safe_extract_tar(archive, self.root / f"out-{index}")
        archive = self.archive([("root//entry", b"bad", "file")])
        with self.assertRaises(libs.LibraryError):
            libs.safe_extract_tar(archive, self.root / "invalid-prefix", "root")
        archive = self.archive([("root", b"file instead of directory", "file")])
        with self.assertRaises(libs.LibraryError):
            libs.safe_extract_tar(archive, self.root / "invalid-root", "root")

    def test_archive_allows_symlinked_workspace_ancestor(self):
        real = self.root / "real"
        real.mkdir()
        linked = self.root / "linked"
        linked.symlink_to(real, target_is_directory=True)
        archive = self.archive([("file", b"upstream bytes", "file")])
        out = linked / "upstream"
        libs.safe_extract_tar(archive, out)
        self.assertEqual((out / "file").read_bytes(), b"upstream bytes")

    def test_archive_preserves_bytes_and_modes(self):
        archive = self.archive([("src/tool", b"\x00\r\n", "file"), ("src/link", b"tool", "link")])
        out = self.root / "out"
        libs.safe_extract_tar(archive, out, "src")
        self.assertEqual((out / "tool").read_bytes(), b"\x00\r\n")
        self.assertEqual(os.readlink(out / "link"), "tool")

    def test_archive_executable_metadata_is_transferred(self):
        archive = self.root / "executable.tar"
        with tarfile.open(archive, "w") as stream:
            entry = tarfile.TarInfo("script.py")
            entry.mode = 0o755
            payload = b"print(42)\n"
            entry.size = len(payload)
            stream.addfile(entry, io.BytesIO(payload))
        out = self.root / "out"
        modes = libs.safe_extract_tar(archive, out)
        self.assertEqual(modes, {"script.py"})
        with mock.patch.object(libs, "WINDOWS", True):
            digest = libs.tree_digest(out, modes)
            self.assertNotEqual(digest, libs.tree_digest(out, set()))

    def test_zip_rejects_traversal_case_collision_and_symlink(self):
        cases = [
            [("../escape", b"bad", None)],
            [("Case", b"one", None), ("case", b"two", None)],
            [("link", b"../escape", stat.S_IFLNK)],
            [("/", b"", None)],
            [("root//entry", b"bad", None)],
        ]
        for index, entries in enumerate(cases):
            with self.subTest(index=index):
                archive = self.root / f"source-{index}.zip"
                with zipfile.ZipFile(archive, "w") as stream:
                    for name, data, kind in entries:
                        item = zipfile.ZipInfo(name)
                        if kind is not None:
                            item.create_system = 3
                            item.external_attr = (kind | 0o777) << 16
                        stream.writestr(item, data)
                digest = libs.digest_file(archive)
                cache = self.root / f"zip-cache-{index}"
                (cache / "downloads").mkdir(parents=True)
                (cache / "downloads" / digest).write_bytes(archive.read_bytes())
                operation = self.root / f"zip-operation-{index}"
                operation.mkdir()
                source = {"url": "https://example.invalid/archive.zip", "sha256": digest,
                          "strip-prefix": "root" if index == 4 else "", "tree-sha256": "0" * 64}
                with self.assertRaises(libs.LibraryError):
                    libs.acquire_archive(source, operation, cache)

    def test_truncated_archive_is_rejected(self):
        archive = self.archive([("file", b"content", "file")])
        archive.write_bytes(archive.read_bytes()[:100])
        with self.assertRaises(tarfile.TarError):
            libs.safe_extract_tar(archive, self.root / "out")

    def test_archive_cache_reuse_and_corruption(self):
        archive = self.archive([("file", b"exact bytes\n", "file")])
        payload = archive.read_bytes()
        expected = self.root / "expected"
        expected.mkdir()
        (expected / "file").write_bytes(b"exact bytes\n")
        source = {"url": "https://example.invalid/official.tar", "sha256": hashlib.sha256(payload).hexdigest(),
                  "strip-prefix": "", "tree-sha256": libs.tree_digest(expected)}

        class Download(io.BytesIO):
            url = source["url"]

        cache = self.root / "cache"
        first = self.root / "first"
        first.mkdir()
        with mock.patch.object(libs.urllib.request, "urlopen", return_value=Download(payload)):
            self.assertEqual(libs.tree_digest(libs.acquire_archive(source, first, cache)), source["tree-sha256"])
        second = self.root / "second"
        second.mkdir()
        with mock.patch.object(libs.urllib.request, "urlopen", side_effect=AssertionError("unexpected download")):
            self.assertEqual(libs.tree_digest(libs.acquire_archive(source, second, cache)), source["tree-sha256"])
        cached = cache / "downloads" / source["sha256"]
        cached.write_bytes(b"corrupt")
        third = self.root / "third"
        third.mkdir()
        with self.assertRaises(libs.LibraryError):
            libs.acquire_archive(source, third, cache)

    def test_interrupted_download_leaves_no_cached_archive(self):
        source = {"url": "https://example.invalid/official.tar", "sha256": "a" * 64,
                  "strip-prefix": "", "tree-sha256": "b" * 64}

        class Interrupted:
            url = source["url"]
            calls = 0

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def read(self, _):
                self.calls += 1
                if self.calls == 1:
                    return b"partial"
                raise OSError("connection interrupted")

        operation = self.root / "operation"
        operation.mkdir()
        cache = self.root / "cache"
        with mock.patch.object(libs.urllib.request, "urlopen", return_value=Interrupted()):
            with self.assertRaises(OSError):
                libs.acquire_archive(source, operation, cache)
        self.assertFalse((cache / "downloads" / source["sha256"]).exists())
        self.assertFalse((operation / "downloads" / "archive.part").exists())

    def test_download_limit_and_wrong_digest_leave_no_cached_object(self):
        source = {"url": "https://example.invalid/official.tar", "sha256": "a" * 64,
                  "strip-prefix": "", "tree-sha256": "b" * 64}

        class Download(io.BytesIO):
            url = source["url"]

        cache = self.root / "cache"
        for label, payload, limit in (("oversized", b"12345678901", 10),
                                      ("wrong-digest", b"wrong", libs.MAX_DOWNLOAD)):
            with self.subTest(label=label):
                operation = self.root / label
                operation.mkdir()
                with mock.patch.object(libs, "MAX_DOWNLOAD", limit), \
                     mock.patch.object(libs.urllib.request, "urlopen", return_value=Download(payload)):
                    with self.assertRaises(libs.LibraryError):
                        libs.acquire_archive(source, operation, cache)
                self.assertFalse((operation / "downloads" / "archive.part").exists())
                self.assertFalse((cache / "downloads" / source["sha256"]).exists())

    def test_concurrent_archive_downloads_preserve_one_verified_object(self):
        archive = self.archive([("file", b"same verified bytes\n", "file")])
        payload = archive.read_bytes()
        expected = self.root / "expected"
        expected.mkdir()
        (expected / "file").write_bytes(b"same verified bytes\n")
        source = {"url": "https://example.invalid/official.tar", "sha256": hashlib.sha256(payload).hexdigest(),
                  "strip-prefix": "", "tree-sha256": libs.tree_digest(expected)}
        barrier = threading.Barrier(2)
        results = []
        errors = []

        class Download(io.BytesIO):
            url = source["url"]

            def read(self, size=-1):
                result = super().read(size)
                if result:
                    barrier.wait(timeout=5)
                return result

        def acquire(index):
            try:
                operation = self.root / f"concurrent-{index}"
                operation.mkdir()
                results.append(libs.tree_digest(libs.acquire_archive(source, operation, self.root / "cache")))
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=acquire, args=(index,)) for index in range(2)]
        with mock.patch.object(libs.urllib.request, "urlopen", side_effect=lambda *_args, **_kwargs: Download(payload)):
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
        self.assertFalse(errors)
        self.assertEqual(results, [source["tree-sha256"], source["tree-sha256"]])
        self.assertEqual(libs.digest_file(self.root / "cache" / "downloads" / source["sha256"]),
                         source["sha256"])


class RecipeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.original_root = libs.ROOT
        libs.ROOT = self.root

    def tearDown(self):
        libs.ROOT = self.original_root
        self.temporary.cleanup()

    def write(self, name: str, extra: str = "", url: str = "https://example.invalid/library.git"):
        folder = self.root / name
        folder.mkdir()
        (folder / "source.toml").write_text(
            'format = 1\nlicense-files = ["LICENSE"]\n[source]\ntype = "git"\nrepository = "' + url + '"\n'
            'version = "1.2.3"\nref = "refs/tags/v1.2.3"\n'
            'revision = "' + 'a' * 40 + '"\ntree = "' + 'b' * 40 + '"\n'
            'sha256 = "' + 'c' * 64 + '"\n' + extra)
        return folder

    def test_discovers_multiple_recipes(self):
        self.write("alpha")
        self.write("beta")
        self.assertEqual(libs.discover(), ["alpha", "beta"])

    def test_shared_integrity_policy_selects_all_recipes(self):
        self.write("alpha")
        self.write("beta")
        with mock.patch.object(libs, "command", return_value=".gitattributes\n"):
            self.assertEqual(libs.affected("base"), ["alpha", "beta"])

    def test_rejects_credentials_unknown_fields_and_moving_ref(self):
        for index, (extra, url) in enumerate([
            ("unknown = 1\n", "https://example.invalid/library.git"),
            ("", "https://user:pass@example.invalid/library.git"),
            ("", "http://example.invalid/library.git"),
        ]):
            name = f"case-{index}"
            self.write(name, extra, url)
            with self.assertRaises(libs.LibraryError):
                libs.load_recipe(name)
        folder = self.write("moving")
        manifest = folder / "source.toml"
        manifest.write_text(manifest.read_text().replace("refs/tags/v1.2.3", "refs/heads/main"))
        with self.assertRaises(libs.LibraryError):
            libs.load_recipe("moving")

    def test_rejects_version_and_revision_mismatch(self):
        folder = self.write("mismatch")
        manifest = folder / "source.toml"
        manifest.write_text(manifest.read_text().replace('version = "1.2.3"', 'version = "1.2.4"'))
        with self.assertRaises(libs.LibraryError):
            libs.load_recipe("mismatch")
        manifest.write_text(manifest.read_text().replace('version = "1.2.4"', 'version = "1.2.3"').replace("a" * 40, "bad"))
        with self.assertRaises(libs.LibraryError):
            libs.load_recipe("mismatch")

    def test_archive_recipe_requires_exact_digest_and_version_identity(self):
        folder = self.root / "archive"
        folder.mkdir()
        recipe = folder / "source.toml"
        recipe.write_text('format = 1\nlicense-files = ["LICENSE"]\n[source]\ntype = "archive"\n'
                          'url = "https://example.invalid/library-1.2.3.tar.gz"\nversion = "1.2.3"\n'
                          f'sha256 = "{"a" * 64}"\ntree-sha256 = "{"b" * 64}"\nstrip-prefix = "library-1.2.3"\n')
        self.assertEqual(libs.load_recipe("archive")["source"]["type"], "archive")
        recipe.write_text(recipe.read_text().replace('version = "1.2.3"', 'version = "1.2.4"'))
        with self.assertRaises(libs.LibraryError):
            libs.load_recipe("archive")
        recipe.write_text(recipe.read_text().replace('version = "1.2.4"', 'version = "1.2.3"')
                          .replace('sha256 = "' + "a" * 64, 'sha256 = "bad'))
        with self.assertRaises(libs.LibraryError):
            libs.load_recipe("archive")


class GitAcquisitionTests(unittest.TestCase):
    def test_exact_git_revision_and_corrupt_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "repository"
            subprocess.run(["git", "init", "-q", str(repository)], check=True)
            (repository / "file.hpp").write_text("correct\n")
            subprocess.run(["git", "-C", str(repository), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repository), "-c", "user.name=Fixture", "-c",
                            "user.email=fixture@example.invalid", "commit", "-qm", "source"], check=True)
            subprocess.run(["git", "-C", str(repository), "tag", "v1.2.3"], check=True)
            revision = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"], text=True).strip()
            tree = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD^{tree}"], text=True).strip()
            source_tree = root / "source-tree"
            source_tree.mkdir()
            (source_tree / "file.hpp").write_text("correct\n")
            source = {"repository": str(repository), "ref": "refs/tags/v1.2.3", "revision": revision,
                      "tree": tree, "sha256": libs.tree_digest(source_tree)}
            cache = root / "cache"
            first = root / "first"
            first.mkdir()
            self.assertEqual(libs.tree_digest(libs.acquire_git(source, first, cache)), source["sha256"])
            second = root / "second"
            second.mkdir()
            self.assertEqual(libs.tree_digest(libs.acquire_git(source, second, cache)), source["sha256"])
            (repository / "file.hpp").write_text("new pinned release\n")
            subprocess.run(["git", "-C", str(repository), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repository), "-c", "user.name=Fixture", "-c",
                            "user.email=fixture@example.invalid", "commit", "-qm", "new release"], check=True)
            subprocess.run(["git", "-C", str(repository), "tag", "v1.2.4"], check=True)
            new_tree = root / "new-tree"
            new_tree.mkdir()
            (new_tree / "file.hpp").write_text("new pinned release\n")
            newer = {"repository": str(repository), "ref": "refs/tags/v1.2.4",
                     "revision": subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"],
                                                         text=True).strip(),
                     "tree": subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD^{tree}"],
                                                     text=True).strip(), "sha256": libs.tree_digest(new_tree)}
            replacement = root / "replacement"
            replacement.mkdir()
            self.assertEqual(libs.tree_digest(libs.acquire_git(newer, replacement, cache)), newer["sha256"])
            self.assertEqual(len(list((cache / "git").iterdir())), 2)
            source["revision"] = "0" * 40
            third = root / "third"
            third.mkdir()
            with self.assertRaises(libs.LibraryError):
                libs.acquire_git(source, third, cache)

    def test_two_cold_acquisitions_share_only_verified_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "repository"
            subprocess.run(["git", "init", "-q", str(repository)], check=True)
            (repository / "source.cpp").write_text("int value() { return 42; }\n")
            subprocess.run(["git", "-C", str(repository), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repository), "-c", "user.name=Fixture", "-c",
                            "user.email=fixture@example.invalid", "commit", "-qm", "source"], check=True)
            subprocess.run(["git", "-C", str(repository), "tag", "v1.2.3"], check=True)
            revision = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"], text=True).strip()
            tree = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD^{tree}"], text=True).strip()
            source_tree = root / "source-tree"
            source_tree.mkdir()
            (source_tree / "source.cpp").write_text("int value() { return 42; }\n")
            source = {"repository": str(repository), "ref": "refs/tags/v1.2.3", "revision": revision,
                      "tree": tree, "sha256": libs.tree_digest(source_tree)}
            cache = root / "cache"
            barrier = threading.Barrier(2)
            results = []
            errors = []

            def acquire(index):
                try:
                    operation = root / f"operation-{index}"
                    operation.mkdir()
                    barrier.wait(timeout=5)
                    results.append(libs.tree_digest(libs.acquire_git(source, operation, cache)))
                except Exception as error:
                    import traceback
                    errors.append(traceback.format_exc())

            threads = [threading.Thread(target=acquire, args=(index,)) for index in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertFalse(errors)
            self.assertEqual(results, [source["sha256"], source["sha256"]])


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.original_root = libs.ROOT
        libs.ROOT = self.root
        package = self.root / "sample"
        package.mkdir()
        (package / "source.toml").write_text(
            'format = 1\nlicense-files = ["LICENSE"]\n[source]\ntype = "git"\nrepository = "https://example.invalid/sample.git"\n'
            'version = "1.0.0"\nref = "refs/tags/v1.0.0"\n'
            'revision = "' + 'a' * 40 + '"\ntree = "' + 'b' * 40 + '"\nsha256 = "' + 'c' * 64 + '"\n')
        (package / "vix.toml").write_text(
            'format = 1\n[project]\nname = "sample"\n[[targets]]\nname = "core"\nkind = "interface"\n')
        (package / "vix.package.toml").write_text(
            'format = 1\n[package]\nsource = "registry"\nregistry = "vix"\n'
            'publisher = "libs"\nname = "sample"\nversion = "1.0.0"\n'
            'license = "MIT"\nrepository = "https://example.invalid/sample"\n'
            '[integration]\ntype = "native-vix"\ninclude-roots = []\n'
            '[[exports]]\nname = "core"\nproject-target = "core"\n')
        operation = self.root / "operation"
        operation.mkdir()
        self.prepared = operation / "prepared"
        self.prepared.mkdir()
        (self.prepared / "upstream").mkdir()
        (self.prepared / "upstream" / "source.hpp").write_text("#pragma once\n")
        for manifest in ("vix.toml", "vix.package.toml"):
            (self.prepared / manifest).write_bytes((package / manifest).read_bytes())
        self.vix = self.root / "vix"
        self.vix.write_bytes(b"fixture binary")
        evidence = {"qualified": True, "package": "sample", "version": "1.0.0",
                    "operation": str(operation), "prepared_tree_sha256": libs.tree_digest(self.prepared),
                    "vix_binary_sha256": libs.digest_file(self.vix)}
        self.evidence = operation / "evidence.json"
        self.evidence.write_text(json.dumps(evidence))

    def tearDown(self):
        libs.ROOT = self.original_root
        self.temporary.cleanup()

    def test_publish_dry_run_never_invokes_vix(self):
        with mock.patch.object(libs, "command", side_effect=AssertionError("unexpected command")):
            result = libs.publish(self.evidence, self.vix, execute=False)
        self.assertFalse(result["published"])

    def test_publish_propagates_registry_version_conflict(self):
        with mock.patch.dict(os.environ, {"VIX_REGISTRY_TOKEN": "test-only"}):
            with mock.patch.object(libs, "command", side_effect=libs.LibraryError("version conflict")):
                with self.assertRaisesRegex(libs.LibraryError, "version conflict"):
                    libs.publish(self.evidence, self.vix, execute=True)

    def test_publish_rejects_changed_prepared_source_or_manifest(self):
        (self.prepared / "upstream" / "source.hpp").write_text("changed\n")
        with self.assertRaises(libs.LibraryError):
            libs.publish(self.evidence, self.vix, execute=False)
        (self.prepared / "upstream" / "source.hpp").write_text("#pragma once\n")
        package = self.root / "sample" / "vix.toml"
        package.write_text(package.read_text() + "\n# changed\n")
        with self.assertRaises(libs.LibraryError):
            libs.publish(self.evidence, self.vix, execute=False)

    def test_preparation_is_deterministic_and_keeps_build_outputs_out(self):
        upstream = self.root / "upstream-input"
        upstream.mkdir()
        (upstream / "source.hpp").write_text("#pragma once\n")
        (upstream / "LICENSE").write_text("Fixture license\n")
        source_digest = libs.tree_digest(upstream)
        outcomes = []
        for index in range(2):
            operation = self.root / f"prep-{index}"
            operation.mkdir()
            source_evidence = {"operation": str(operation), "upstream": str(upstream),
                               "source_tree_sha256": source_digest, "executable_paths": []}
            original_mask = os.umask(0o002 if index == 0 else 0o022)
            try:
                with mock.patch.object(libs, "fetch", return_value=source_evidence):
                    outcomes.append(libs.prepare("sample", self.root / "workspace"))
            finally:
                os.umask(original_mask)
            self.assertEqual((operation / "prepared" / "upstream" / "LICENSE").read_text(), "Fixture license\n")
            self.assertFalse((operation / "prepared" / "build").exists())
        self.assertEqual(outcomes[0]["prepared_tree_sha256"], outcomes[1]["prepared_tree_sha256"])
        self.assertEqual(outcomes[0]["bundle_sha256"], outcomes[1]["bundle_sha256"])

    def test_incompatible_patch_is_rejected_before_preparation(self):
        package = self.root / "sample"
        patches = package / "patches"
        patches.mkdir()
        patch = patches / "wrong.patch"
        patch.write_text("diff --git a/missing.hpp b/missing.hpp\n"
                         "--- a/missing.hpp\n+++ b/missing.hpp\n@@ -1 +1 @@\n-old\n+new\n")
        recipe = package / "source.toml"
        recipe.write_text(recipe.read_text() + f'\n[[patches]]\npath = "patches/wrong.patch"\n'
                          f'sha256 = "{libs.digest_file(patch)}"\n')
        operation = self.root / "patch-operation"
        operation.mkdir()
        upstream = operation / "upstream-input"
        upstream.mkdir()
        (upstream / "source.hpp").write_text("#pragma once\n")
        (upstream / "LICENSE").write_text("Fixture license\n")
        evidence = {"operation": str(operation), "upstream": str(upstream),
                    "source_tree_sha256": libs.tree_digest(upstream), "executable_paths": []}
        with mock.patch.object(libs, "fetch", return_value=evidence):
            with self.assertRaises(libs.LibraryError):
                libs.prepare("sample", self.root / "workspace")


if __name__ == "__main__":
    unittest.main()
