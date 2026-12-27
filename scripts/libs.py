#!/usr/bin/env python3
"""Acquire and qualify immutable upstream sources for Vix packages."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
import unicodedata
import urllib.parse
import urllib.request
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
MAX_DOWNLOAD = 512 * 1024 * 1024
MAX_EXTRACTED = 2 * 1024 * 1024 * 1024
MAX_FILES = 100_000
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\Z")
NAME = re.compile(r"[a-z][a-z0-9-]*\Z")
WINDOWS_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


class LibraryError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise LibraryError(message)


def command(*args: str, cwd: Path | None = None, timeout: int = 300, output: Path | None = None) -> str:
    try:
        if output is not None:
            with output.open("wb") as stream:
                subprocess.run(args, cwd=cwd, stdout=stream, stderr=subprocess.PIPE, check=True, timeout=timeout)
            return ""
        result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=True, timeout=timeout)
        return result.stdout.strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        detail = getattr(error, "stderr", b"")
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", "replace")
        raise LibraryError(f"Command failed: {args[0]} {args[1] if len(args) > 1 else ''}: {detail.strip()}") from error


def digest_file(path: Path) -> str:
    require(path.stat().st_size <= MAX_EXTRACTED, f"File exceeds the hashing limit: {path}")
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def safe_parts(name: str) -> tuple[str, ...]:
    require(name and len(name.encode("utf-8")) <= 4096 and "\\" not in name and "\0" not in name,
            f"Unsafe path: {name!r}")
    path = PurePosixPath(name)
    require(not path.is_absolute() and all(part not in ("", ".", "..") for part in name.split("/")),
            f"Unsafe path: {name!r}")
    for part in path.parts:
        require(len(part.encode("utf-16-le")) // 2 <= 255 and not part.endswith((".", " ")) and
                not any(ord(char) < 32 or char in '<>:"|?*' for char in part) and
                part.split(".")[0].lower() not in WINDOWS_RESERVED,
                f"Path is not portable to Windows: {name!r}")
    return path.parts


def portable_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def check_link(root: Path, link: Path, target: str) -> None:
    require(target and len(target.encode("utf-8")) <= 4096 and
            not target.startswith(("/", "\\")) and "\\" not in target and ":" not in target,
            f"Unsafe symbolic link: {link} -> {target}")
    resolved = (link.parent / target).resolve(strict=False)
    require(resolved.is_relative_to(root.resolve()), f"Symbolic link escapes source tree: {link} -> {target}")


def tree_digest(root: Path, executable_paths: set[str] | None = None) -> str:
    """Hash paths, POSIX executable bits, entry types, exact bytes and symlink targets."""
    require(root.is_dir() and not root.is_symlink(), f"Missing source tree: {root}")
    entries: list[tuple[str, Path]] = []
    seen: dict[str, str] = {}
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            path = Path(base) / name
            relative = path.relative_to(root).as_posix()
            safe_parts(relative)
            for depth in range(1, len(PurePosixPath(relative).parts) + 1):
                prefix = "/".join(PurePosixPath(relative).parts[:depth])
                folded = portable_key(prefix)
                require(folded not in seen or seen[folded] == prefix,
                        f"Case-insensitive path collision: {relative}")
                seen[folded] = prefix
            entries.append((relative, path))
    require(len(entries) <= MAX_FILES, "Source tree exceeds the entry limit")
    hasher = hashlib.sha256(b"VIX-LIBS-TREE-v1\0")
    total = 0
    for relative, path in sorted(entries):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            kind, data = b"dir", b""
        elif stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            check_link(root, path, target)
            require(path.resolve(strict=False).exists(), f"Dangling source link: {relative}")
            kind, data = b"link", target.encode("utf-8")
        elif stat.S_ISREG(info.st_mode):
            require(info.st_size <= MAX_DOWNLOAD, f"File exceeds the size limit: {relative}")
            executable = (relative in executable_paths if WINDOWS and executable_paths is not None
                          else bool(info.st_mode & 0o111))
            kind = b"exec" if executable else b"file"
            data = None
        else:
            raise LibraryError(f"Unsupported source entry: {relative}")
        size = info.st_size if data is None else len(data)
        total += size
        require(total <= MAX_EXTRACTED, "Source tree exceeds the total size limit")
        encoded = relative.encode("utf-8")
        hasher.update(len(encoded).to_bytes(8, "big") + encoded + kind + b"\0" + size.to_bytes(8, "big"))
        if data is None:
            observed = 0
            with path.open("rb") as stream:
                while block := stream.read(1024 * 1024):
                    observed += len(block)
                    require(observed <= MAX_DOWNLOAD, f"File grew while hashing: {relative}")
                    hasher.update(block)
            require(observed == size, f"File changed while hashing: {relative}")
        else:
            hasher.update(data)
    return hasher.hexdigest()


def load_recipe(name: str) -> dict:
    require(bool(NAME.fullmatch(name)), f"Invalid package name: {name}")
    folder = ROOT / name
    require((folder / "source.toml").is_file(), f"Unknown package: {name}")
    with (folder / "source.toml").open("rb") as stream:
        recipe = tomllib.load(stream)
    require(set(recipe) <= {"format", "source", "license-files", "patches"} and recipe.get("format") == 1,
            f"Invalid source.toml format for {name}")
    licenses = recipe.get("license-files")
    require(isinstance(licenses, list) and licenses and all(isinstance(path, str) and
            len(safe_parts(path)) >= 1 for path in licenses) and len(licenses) == len(set(licenses)),
            "Source recipe must identify distinct upstream license files")
    source = recipe.get("source")
    require(isinstance(source, dict), "Missing [source] table")
    kind = source.get("type")
    require(kind in {"git", "archive"}, "Source type must be git or archive")
    required = ({"type", "repository", "version", "revision", "ref", "tree", "sha256"} if kind == "git" else
                {"type", "url", "version", "sha256", "tree-sha256", "strip-prefix"})
    require(set(source) == required, f"Unexpected or missing {kind} source fields")
    require(isinstance(source["version"], str) and VERSION.fullmatch(source["version"]), "Invalid upstream version")
    url = source["repository"] if kind == "git" else source["url"]
    require(isinstance(url, str), "Source URL must be a string")
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password and
            not parsed.query and not parsed.fragment, "Source URL must be credential-free HTTPS")
    for field in ({"sha256", "tree-sha256"} if kind == "archive" else {"sha256"}):
        require(isinstance(source[field], str) and HEX64.fullmatch(source[field]), f"Invalid {field}")
    if kind == "git":
        require(isinstance(source["revision"], str) and HEX40.fullmatch(source["revision"]), "Invalid Git revision")
        require(isinstance(source["tree"], str) and HEX40.fullmatch(source["tree"]), "Invalid Git tree")
        require(isinstance(source["ref"], str) and source["ref"].startswith("refs/tags/") and
                source["ref"].split("/")[-1] in {source["version"], "v" + source["version"]},
                "Git source must use a version-matching immutable tag")
    else:
        require(isinstance(source["strip-prefix"], str), "Archive strip-prefix must be a string")
        if source["strip-prefix"]:
            safe_parts(source["strip-prefix"])
        require(source["version"] in urllib.parse.unquote(parsed.path) or
                source["version"] in source["strip-prefix"],
                "Archive URL or root must identify the declared upstream version")
    patches = recipe.get("patches", [])
    require(isinstance(patches, list), "Patches must be an array")
    for patch in patches:
        require(isinstance(patch, dict) and set(patch) == {"path", "sha256"}, "Invalid patch entry")
        require(isinstance(patch["path"], str) and patch["path"].startswith("patches/") and
                len(safe_parts(patch["path"])) == 2, "Patch must be in the package patches directory")
        require(isinstance(patch["sha256"], str) and HEX64.fullmatch(patch["sha256"]), "Invalid patch digest")
        require((folder / patch["path"]).is_file(), f"Missing patch: {patch['path']}")
    return recipe


def discover() -> list[str]:
    return sorted(path.parent.name for path in ROOT.glob("*/source.toml") if NAME.fullmatch(path.parent.name))


def safe_extract_tar(archive: Path, target: Path, prefix: str = "") -> set[str]:
    target.mkdir(parents=True, exist_ok=False)
    seen: set[str] = set()
    executable_paths: set[str] = set()
    count = total = 0
    with tarfile.open(archive, "r:*") as stream:
        for member in stream:
            name = member.name.removeprefix("./")
            if prefix:
                require(name == prefix or name.startswith(prefix + "/"), f"Unexpected archive root: {name}")
                if name == prefix:
                    require(member.isdir(), f"Archive root is not a directory: {name}")
                    continue
                name = name[len(prefix) + 1:]
            if not name:
                require(member.isdir() and member.name in (".", "./"), "Invalid archive root entry")
                continue
            safe_parts(name)
            folded = portable_key(name)
            require(folded not in seen, f"Archive path collision: {name}")
            seen.add(folded)
            count += 1
            require(count <= MAX_FILES, "Archive exceeds entry limit")
            destination = target.joinpath(*PurePosixPath(name).parts)
            parent = destination.parent
            while parent != target.parent:
                require(not parent.is_symlink(), f"Archive entry traverses a link: {name}")
                parent = parent.parent
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
            elif member.issym():
                destination.parent.mkdir(parents=True, exist_ok=True)
                check_link(target, destination, member.linkname)
                destination.symlink_to(member.linkname)
            elif member.isfile():
                require(member.size <= MAX_DOWNLOAD, f"Archive file exceeds size limit: {name}")
                total += member.size
                require(total <= MAX_EXTRACTED, "Archive exceeds extracted size limit")
                destination.parent.mkdir(parents=True, exist_ok=True)
                source = stream.extractfile(member)
                require(source is not None, f"Archive file is unreadable: {name}")
                with destination.open("xb") as output:
                    copied = shutil.copyfileobj(source, output, 1024 * 1024)
                require(destination.stat().st_size == member.size, f"Incomplete archive file: {name}")
                destination.chmod(0o755 if member.mode & 0o111 else 0o644)
                if member.mode & 0o111:
                    executable_paths.add(name)
            else:
                raise LibraryError(f"Unsupported archive entry: {name}")
    tree_digest(target, executable_paths)
    return executable_paths


def acquire_git(source: dict, operation: Path, cache: Path) -> Path:
    repository = source["repository"]
    cache_key = repository + "\0" + source["ref"] + "\0" + source["revision"]
    bare = cache / "git" / hashlib.sha256(cache_key.encode()).hexdigest()
    if not bare.exists():
        temporary = operation / "downloads" / "git-cache"
        temporary.parent.mkdir(parents=True, exist_ok=True)
        command("git", "init", "--bare", str(temporary))
        command("git", "--git-dir", str(temporary), "remote", "add", "origin", repository)
        command("git", "--git-dir", str(temporary), "fetch", "--depth=1", "origin", source["ref"], timeout=600)
        require(command("git", "--git-dir", str(temporary), "rev-parse", "FETCH_HEAD^{commit}") == source["revision"],
                "Official tag does not match the pinned commit")
        bare.parent.mkdir(parents=True, exist_ok=True)
        try:
            temporary.rename(bare)
        except OSError:
            if not bare.is_dir():
                raise
            def remove_readonly(function, path, error):
                if not isinstance(error[1], PermissionError):
                    raise error[1]
                os.chmod(path, stat.S_IWRITE)
                function(path)

            shutil.rmtree(temporary, onerror=remove_readonly)
    require(command("git", "--git-dir", str(bare), "config", "--get", "remote.origin.url") == repository,
            "Git cache repository identity changed")
    require(command("git", "--git-dir", str(bare), "cat-file", "-t", source["revision"]) == "commit",
            "Pinned Git commit is unavailable in the cache")
    require(command("git", "--git-dir", str(bare), "rev-parse", source["revision"] + "^{tree}") == source["tree"],
            "Pinned Git tree does not match the recipe")
    listing = command("git", "--git-dir", str(bare), "ls-tree", "-r", source["revision"])
    require(not any(line.startswith("160000 ") for line in listing.splitlines()), "Undeclared Git submodule in upstream source")
    archive = operation / "downloads" / "source.tar"
    archive.parent.mkdir(parents=True, exist_ok=True)
    command("git", "--git-dir", str(bare), "archive", "--format=tar", source["revision"], output=archive)
    require(archive.stat().st_size <= MAX_EXTRACTED, "Git archive exceeds the size limit")
    upstream = operation / "upstream"
    executable_paths = safe_extract_tar(archive, upstream)
    (operation / "upstream-executable-paths.json").write_text(json.dumps(sorted(executable_paths)))
    for path in upstream.rglob("*"):
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as stream:
                require(not stream.read(43).startswith(b"version https://git-lfs.github.com/spec/v1"),
                        f"Unresolved Git LFS pointer: {path.relative_to(upstream)}")
    require(tree_digest(upstream, executable_paths) == source["sha256"], "Upstream source tree digest mismatch")
    return upstream


def acquire_archive(source: dict, operation: Path, cache: Path) -> Path:
    archive = cache / "downloads" / source["sha256"]
    archive.parent.mkdir(parents=True, exist_ok=True)
    if archive.exists():
        require(digest_file(archive) == source["sha256"], "Cached archive is corrupt")
    else:
        temporary = operation / "downloads" / "archive.part"
        temporary.parent.mkdir(parents=True, exist_ok=True)
        try:
            hasher = hashlib.sha256()
            size = 0
            request = urllib.request.Request(source["url"], headers={"User-Agent": "vix-libraries/1"})
            with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as output:
                redirected = urllib.parse.urlsplit(response.url)
                require(redirected.scheme == "https" and not redirected.username and not redirected.password,
                        "Archive redirect left credential-free HTTPS")
                while block := response.read(1024 * 1024):
                    size += len(block)
                    require(size <= MAX_DOWNLOAD, "Archive download exceeds size limit")
                    output.write(block)
                    hasher.update(block)
            require(hasher.hexdigest() == source["sha256"], "Archive SHA-256 mismatch")
            try:
                os.link(temporary, archive)
            except FileExistsError:
                require(digest_file(archive) == source["sha256"], "Concurrent archive cache is corrupt")
        finally:
            temporary.unlink(missing_ok=True)
    upstream = operation / "upstream"
    executable_paths: set[str] = set()
    if tarfile.is_tarfile(archive):
        executable_paths = safe_extract_tar(archive, upstream, source["strip-prefix"])
    elif zipfile.is_zipfile(archive):
        upstream.mkdir()
        total = 0
        with zipfile.ZipFile(archive) as stream:
            seen: set[str] = set()
            for entry in stream.infolist():
                name = entry.filename[:-1] if entry.is_dir() else entry.filename
                prefix = source["strip-prefix"]
                require(not prefix or name == prefix or name.startswith(prefix + "/"), f"Unexpected archive root: {name}")
                if prefix and name == prefix:
                    require(entry.is_dir(), f"Archive root is not a directory: {name}")
                    continue
                name = name[len(prefix) + 1:] if prefix else name
                require(bool(name), "Invalid ZIP root entry")
                safe_parts(name)
                require(portable_key(name) not in seen, f"Archive path collision: {name}")
                seen.add(portable_key(name))
                require(len(seen) <= MAX_FILES, "Archive exceeds entry limit")
                kind = (entry.external_attr >> 16) & 0o170000
                require(kind in (0, stat.S_IFREG, stat.S_IFDIR), f"Unsupported ZIP entry: {name}")
                destination = upstream.joinpath(*PurePosixPath(name).parts)
                if entry.is_dir():
                    destination.mkdir(parents=True, exist_ok=True)
                else:
                    total += entry.file_size
                    require(total <= MAX_EXTRACTED and entry.file_size <= MAX_DOWNLOAD, "ZIP exceeds size limit")
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with stream.open(entry) as input_stream, destination.open("xb") as output:
                        shutil.copyfileobj(input_stream, output, 1024 * 1024)
                    require(destination.stat().st_size == entry.file_size, f"Incomplete ZIP entry: {name}")
                    destination.chmod(0o755 if entry.external_attr >> 16 & 0o111 else 0o644)
                    if entry.external_attr >> 16 & 0o111:
                        executable_paths.add(name)
    else:
        raise LibraryError("Unsupported archive format")
    (operation / "upstream-executable-paths.json").write_text(json.dumps(sorted(executable_paths)))
    require(tree_digest(upstream, executable_paths) == source["tree-sha256"], "Archive source tree digest mismatch")
    return upstream


def new_operation(workspace: Path) -> Path:
    operations = workspace / "operations"
    operations.mkdir(parents=True, exist_ok=True)
    for _ in range(32):
        operation = operations / uuid.uuid4().hex[:16]
        try:
            operation.mkdir()
        except FileExistsError:
            continue
        return operation
    raise LibraryError("Could not allocate a unique operation directory")


def validate_manifests(name: str, source: dict) -> None:
    folder = ROOT / name
    with (folder / "vix.toml").open("rb") as stream:
        project = tomllib.load(stream)
    with (folder / "vix.package.toml").open("rb") as stream:
        package = tomllib.load(stream)
    identity = package.get("package", {})
    require(identity.get("source") == "registry" and identity.get("registry") == "vix" and
            identity.get("publisher") == "libs" and identity.get("name") == name and
            identity.get("version") == source["version"], "Package identity does not match source recipe")
    require(identity.get("license") and identity.get("repository"), "Package license and provenance are required")
    targets = {target.get("name") for target in project.get("targets", [])}
    exports = package.get("exports", [])
    require(exports and len(exports) == len({entry.get("name") for entry in exports}), "Package exports are missing or duplicate")
    require(all(entry.get("project-target") in targets for entry in exports), "Export refers to an unknown native target")


def fetch(name: str, workspace: Path) -> dict:
    recipe = load_recipe(name)
    source = recipe["source"]
    operation = new_operation(workspace)
    upstream = (acquire_git(source, operation, workspace / "cache") if source["type"] == "git" else
                acquire_archive(source, operation, workspace / "cache"))
    executable_paths = set(json.loads((operation / "upstream-executable-paths.json").read_text()))
    evidence = {"package": name, "version": source["version"], "source_type": source["type"],
                "source_revision": source.get("revision"),
                "source_tree_sha256": tree_digest(upstream, executable_paths),
                "executable_paths": sorted(executable_paths),
                "operation": str(operation), "upstream": str(upstream)}
    (operation / "source-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence


def prepare(name: str, workspace: Path) -> dict:
    recipe = load_recipe(name)
    source = recipe["source"]
    validate_manifests(name, source)
    source_evidence = fetch(name, workspace)
    operation = Path(source_evidence["operation"])
    upstream = Path(source_evidence["upstream"])
    for relative in recipe["license-files"]:
        license_file = upstream.joinpath(*PurePosixPath(relative).parts)
        require(license_file.is_file() and not license_file.is_symlink(),
                f"Required upstream license is missing: {relative}")
    prepared = operation / "prepared"
    prepared.mkdir()
    shutil.copytree(upstream, prepared / "upstream", symlinks=True)
    executable_paths = {"upstream/" + path for path in source_evidence["executable_paths"]}
    for patch in recipe.get("patches", []):
        patch_path = ROOT / name / patch["path"]
        require(digest_file(patch_path) == patch["sha256"], f"Patch digest mismatch: {patch['path']}")
        if WINDOWS:
            require(not re.search(r"^(?:new file mode|new mode|old mode) 100755$",
                                  patch_path.read_text(encoding="utf-8"), re.MULTILINE),
                    f"Executable mode changes in patches require POSIX preparation: {patch['path']}")
        command("git", "apply", "--check", str(patch_path), cwd=prepared / "upstream")
        command("git", "apply", str(patch_path), cwd=prepared / "upstream")
    for manifest in ("vix.toml", "vix.package.toml"):
        destination = prepared / manifest
        require(not destination.exists(), f"Upstream already contains {manifest}; integration would overwrite it")
        shutil.copyfile(ROOT / name / manifest, destination)
    if recipe.get("patches") and not WINDOWS:
        executable_paths = {path.relative_to(prepared).as_posix() for path in prepared.rglob("*")
                            if path.is_file() and path.stat().st_mode & 0o111}
    content_digest = tree_digest(prepared, executable_paths)
    bundle = operation / "prepared.tar"
    with tarfile.open(bundle, "w") as stream:
        for path in sorted(prepared.rglob("*")):
            relative = path.relative_to(prepared).as_posix()
            info = stream.gettarinfo(str(path), relative)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if info.isdir():
                info.mode = 0o755
            elif info.isfile():
                info.mode = 0o755 if relative in executable_paths else 0o644
            if info.isfile():
                with path.open("rb") as source_stream:
                    stream.addfile(info, source_stream)
            else:
                stream.addfile(info)
    evidence = {"package": name, "version": source["version"], "source_type": source["type"],
                "source_revision": source.get("revision"), "source_tree_sha256": source_evidence["source_tree_sha256"],
                "prepared_tree_sha256": content_digest, "bundle_sha256": digest_file(bundle),
                "executable_paths": sorted(executable_paths),
                "operation": str(operation), "bundle": str(bundle), "qualified": False}
    (operation / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence


def consume_bundle(name: str, bundle: Path, expected: str, bundle_sha: str, workspace: Path) -> dict:
    recipe = load_recipe(name)
    require(digest_file(bundle) == bundle_sha, "Transferred bundle SHA-256 mismatch")
    operation = new_operation(workspace)
    prepared = operation / "prepared"
    executable_paths = safe_extract_tar(bundle, prepared)
    require(tree_digest(prepared, executable_paths) == expected, "Transferred prepared source digest mismatch")
    if not recipe.get("patches"):
        source_digest = (recipe["source"]["sha256"] if recipe["source"]["type"] == "git" else
                         recipe["source"]["tree-sha256"])
        upstream_modes = {path.removeprefix("upstream/") for path in executable_paths
                          if path.startswith("upstream/")}
        require(tree_digest(prepared / "upstream", upstream_modes) == source_digest,
                "Transferred upstream source digest mismatch")
    for manifest in ("vix.toml", "vix.package.toml"):
        require((prepared / manifest).read_bytes() == (ROOT / name / manifest).read_bytes(),
                f"Transferred {manifest} differs from the reviewed integration")
    validate_manifests(name, recipe["source"])
    evidence = {"package": name, "version": recipe["source"]["version"], "source_type": recipe["source"]["type"],
                "prepared_tree_sha256": expected, "bundle_sha256": digest_file(bundle),
                "executable_paths": sorted(executable_paths),
                "operation": str(operation), "bundle": str(bundle), "qualified": False}
    (operation / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence


def qualify(name: str, evidence: dict, vix: Path, profile: str = "Both") -> dict:
    operation = Path(evidence["operation"])
    prepared = operation / "prepared"
    require(tree_digest(prepared, set(evidence["executable_paths"])) == evidence["prepared_tree_sha256"],
            "Prepared source changed before qualification")
    require(vix.is_file(), f"Vix binary not found: {vix}")
    test = ROOT / name / "tests" / "qualify.py"
    require(test.is_file(), f"Missing package qualification: {test}")
    build = operation / "build"
    shutil.copytree(prepared, build, symlinks=True)
    started = time.monotonic()
    command(sys.executable, str(test), "--vix", str(vix.resolve()), "--source", str(build),
            "--prepared", str(prepared),
            "--workspace", str(operation / "qualification"), "--profile", profile, cwd=ROOT, timeout=3600)
    require(tree_digest(prepared, set(evidence["executable_paths"])) == evidence["prepared_tree_sha256"],
            "Qualified source was modified")
    evidence.update({"qualified": True, "vix_version": command(str(vix), "--version"),
                     "vix_binary_sha256": digest_file(vix), "qualification_profile": profile,
                     "qualification_seconds": round(time.monotonic() - started, 3)})
    (operation / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence


def publish(evidence_file: Path, vix: Path, execute: bool) -> dict:
    evidence = json.loads(evidence_file.read_text())
    require(evidence.get("qualified") is True, "Package has not been qualified")
    prepared = Path(evidence["operation"]) / "prepared"
    require(tree_digest(prepared, set(evidence.get("executable_paths", []))) == evidence["prepared_tree_sha256"],
            "Prepared source changed after qualification")
    require(digest_file(vix) == evidence["vix_binary_sha256"], "Vix binary differs from qualification")
    require(evidence["package"] in discover(), "Unknown package in qualification evidence")
    validate_manifests(evidence["package"], load_recipe(evidence["package"])["source"])
    for manifest in ("vix.toml", "vix.package.toml"):
        require((prepared / manifest).read_bytes() == (ROOT / evidence["package"] / manifest).read_bytes(),
                f"Reviewed {manifest} changed since qualification")
    if execute:
        require(bool(os.environ.get("VIX_REGISTRY_TOKEN")), "VIX_REGISTRY_TOKEN is required for noninteractive publication")
        command(str(vix), "publish", cwd=prepared, timeout=600)
    return {"package": evidence["package"], "version": evidence["version"],
            "prepared_tree_sha256": evidence["prepared_tree_sha256"], "published": execute}


def publish_qualified_bundle(name: str, bundle: Path, digest: str, bundle_sha: str,
                             workspace: Path, vix: Path, run_id: int, execute: bool) -> dict:
    require(run_id > 0, "A completed qualifying workflow run is required")
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_REPOSITORY") == "vixcpp/libs",
            "Bundle publication is restricted to the vixcpp/libs workflow")
    require(os.environ.get("GITHUB_SHA"), "Missing checked-out commit identity")
    run = json.loads(command("gh", "api", f"repos/vixcpp/libs/actions/runs/{run_id}"))
    require(run.get("status") == "completed" and run.get("conclusion") == "success" and
            run.get("head_sha") == os.environ["GITHUB_SHA"] and run.get("head_branch") == "main" and
            run.get("event") == "push" and run.get("name") == "Qualify Vix Libraries",
            "Qualification workflow provenance is not valid for publication")
    evidence = consume_bundle(name, bundle, digest, bundle_sha, workspace)
    prepared = Path(evidence["operation"]) / "prepared"
    require(tree_digest(prepared, set(evidence["executable_paths"])) == digest,
            "Prepared source changed before publication")
    if execute:
        require(bool(os.environ.get("VIX_REGISTRY_TOKEN")), "VIX_REGISTRY_TOKEN is required")
        command(str(vix), "publish", cwd=prepared, timeout=600)
    return {"package": name, "version": evidence["version"], "prepared_tree_sha256": digest,
            "qualification_run": run_id, "published": execute}


def check_updates(name: str) -> dict:
    source = load_recipe(name)["source"]
    require(source["type"] == "git", "Update discovery currently supports Git tags only")
    tags = command("git", "ls-remote", "--tags", source["repository"], timeout=120)
    refs = {}
    for line in tags.splitlines():
        revision, ref = line.split("\t", 1)
        refs[ref] = revision
    versions = {}
    for ref, revision in refs.items():
        if not ref.startswith("refs/tags/") or ref.endswith("^{}"):
            continue
        text = ref.removeprefix("refs/tags/").removeprefix("v")
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", text):
            versions[text] = (ref, refs.get(ref + "^{}", revision))
    newest = max(versions, key=lambda v: tuple(map(int, v.split("."))), default=None)
    return {"package": name, "current": source["version"], "latest_stable": newest,
            "latest_ref": versions[newest][0] if newest else None,
            "latest_revision": versions[newest][1] if newest else None,
            "update_available": bool(newest and tuple(map(int, newest.split("."))) >
                                     tuple(map(int, source["version"].split("."))))}


def propose_updates(workspace: Path) -> list[dict]:
    proposals = []
    for name in discover():
        recipe = load_recipe(name)
        source = recipe["source"]
        if source["type"] != "git":
            continue
        update = check_updates(name)
        if not update["update_available"]:
            continue
        require(not recipe.get("patches"), f"{name}: upstream update requires manual patch review")
        old = fetch(name, workspace)
        old_licenses = {relative: Path(old["upstream"]) / relative for relative in recipe["license-files"]}
        require(all(path.is_file() and not path.is_symlink() for path in old_licenses.values()),
                f"{name}: upstream license is missing")
        operation = new_operation(workspace)
        bare = operation / "git"
        command("git", "init", "--bare", str(bare))
        command("git", "--git-dir", str(bare), "remote", "add", "origin", source["repository"])
        command("git", "--git-dir", str(bare), "fetch", "--depth=1", "origin", update["latest_ref"], timeout=600)
        revision = command("git", "--git-dir", str(bare), "rev-parse", "FETCH_HEAD^{commit}")
        require(revision == update["latest_revision"], f"{name}: official tag changed during update discovery")
        tree = command("git", "--git-dir", str(bare), "rev-parse", "FETCH_HEAD^{tree}")
        listing = command("git", "--git-dir", str(bare), "ls-tree", "-r", revision)
        require(not any(line.startswith("160000 ") for line in listing.splitlines()),
                f"{name}: new upstream release contains an undeclared submodule")
        archive = operation / "new-source.tar"
        command("git", "--git-dir", str(bare), "archive", "--format=tar", revision, output=archive)
        require(archive.stat().st_size <= MAX_EXTRACTED, "Upstream archive exceeds the size limit")
        new_source = operation / "upstream"
        safe_extract_tar(archive, new_source)
        for path in new_source.rglob("*"):
            if path.is_file() and not path.is_symlink():
                with path.open("rb") as stream:
                    require(not stream.read(43).startswith(b"version https://git-lfs.github.com/spec/v1"),
                            f"{name}: new upstream release contains an unresolved Git LFS pointer")
        require(all((new_source / relative).is_file() and not (new_source / relative).is_symlink() and
                    digest_file(new_source / relative) == digest_file(old)
                    for relative, old in old_licenses.items()),
                f"{name}: upstream license changed; manual review is required")
        with (ROOT / name / "vix.toml").open("rb") as stream:
            manifest = tomllib.load(stream)
        for target in manifest.get("targets", []):
            for relative in target.get("sources", []):
                require(relative.startswith("upstream/") and (new_source / relative.removeprefix("upstream/")).is_file(),
                        f"{name}: native source layout changed: {relative}")
        digest = tree_digest(new_source)
        recipe_file = ROOT / name / "source.toml"
        text = recipe_file.read_text()
        for field, before, after in (("version", source["version"], update["latest_stable"]),
                                     ("ref", source["ref"], update["latest_ref"]),
                                     ("revision", source["revision"], revision),
                                     ("tree", source["tree"], tree),
                                     ("sha256", source["sha256"], digest)):
            existing = f'{field} = "{before}"'
            require(text.count(existing) == 1, f"{name}: source recipe cannot be updated safely")
            text = text.replace(existing, f'{field} = "{after}"')
        recipe_file.write_text(text)
        package_file = ROOT / name / "vix.package.toml"
        package_text = package_file.read_text()
        old_version = f'version = "{source["version"]}"'
        require(package_text.count(old_version) == 1, f"{name}: package version cannot be updated safely")
        package_file.write_text(package_text.replace(old_version, f'version = "{update["latest_stable"]}"'))
        proposals.append({"package": name, "from": source["version"], "to": update["latest_stable"],
                          "revision": revision, "tree_sha256": digest})
    return proposals


def affected(base: str) -> list[str]:
    names = discover()
    try:
        changed = command("git", "diff", "--name-only", base, "HEAD", cwd=ROOT).splitlines()
    except LibraryError:
        return names
    if any(path.startswith(("scripts/", "tests/", ".github/workflows/")) or
           path in {".gitignore", ".gitattributes"} for path in changed):
        return names
    selected = {path.split("/", 1)[0] for path in changed if path.split("/", 1)[0] in names}
    while True:
        previous = set(selected)
        for name in names:
            with (ROOT / name / "vix.toml").open("rb") as stream:
                manifest = tomllib.load(stream)
            for dependency in manifest.get("packages", []):
                if dependency.get("source") == "registry" and dependency.get("publisher") == "libs" and \
                        dependency.get("name") in selected:
                    selected.add(name)
        if selected == previous:
            return sorted(selected)


def verify_registry(name: str, workspace: Path, vix: Path) -> dict:
    recipe = load_recipe(name)
    operation = new_operation(workspace)
    verifier = ROOT / name / "tests" / "verify.py"
    require(verifier.is_file(), f"Missing Registry verification for {name}")
    command(sys.executable, str(verifier), "--vix", str(vix), "--version", recipe["source"]["version"],
            "--workspace", str(operation), timeout=1800)
    return {"package": name, "version": recipe["source"]["version"], "verified": True,
            "operation": str(operation)}


def main() -> None:
    require(sys.version_info >= (3, 11), "Python 3.11 or newer is required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["discover", "select", "validate", "fetch", "prepare", "qualify", "publish", "verify", "check-updates", "propose-updates"])
    parser.add_argument("package", nargs="?")
    parser.add_argument("--workspace", type=Path, default=Path.cwd() / ".vix-libs")
    parser.add_argument("--vix", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--digest")
    parser.add_argument("--bundle-sha")
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--execute", action="store_true", help="Actually publish; the default is a dry run")
    parser.add_argument("--base", help="Base commit for affected-package selection")
    parser.add_argument("--profile", choices=["Both", "Debug", "Release"], default="Both")
    parser.add_argument("--qualification-run", type=int)
    args = parser.parse_args()
    if args.operation == "discover":
        require(args.package is None, "discover does not accept a package")
        print(json.dumps(discover()))
        return
    if args.operation == "select":
        require(args.base, "select requires --base")
        print(json.dumps(affected(args.base)))
        return
    if args.operation == "propose-updates":
        require(args.package is None, "propose-updates selects all Git recipes")
        print(json.dumps(propose_updates(args.workspace.resolve()), sort_keys=True))
        return
    if args.operation == "publish":
        require(args.vix, "publish requires --vix")
        if args.bundle:
            require(args.package and args.digest and args.bundle_sha and args.qualification_run,
                    "Bundle publication requires package, digests, and --qualification-run")
            result = publish_qualified_bundle(args.package, args.bundle, args.digest, args.bundle_sha,
                                              args.workspace.resolve(), args.vix, args.qualification_run, args.execute)
        else:
            require(args.evidence, "Local publication requires --evidence")
            result = publish(args.evidence, args.vix, args.execute)
        print(json.dumps(result, sort_keys=True))
        return
    require(args.package is not None, f"{args.operation} requires a package")
    if args.operation == "verify":
        require(args.vix, "verify requires --vix")
        print(json.dumps(verify_registry(args.package, args.workspace.resolve(), args.vix.resolve()), sort_keys=True))
        return
    if args.operation == "validate":
        source = load_recipe(args.package)["source"]
        validate_manifests(args.package, source)
        print(json.dumps({"package": args.package, "version": source["version"], "valid": True}))
    elif args.operation == "check-updates":
        print(json.dumps(check_updates(args.package), sort_keys=True))
    elif args.operation in {"fetch", "prepare", "qualify"}:
        require(not args.execute, "--execute applies only to publish")
        if args.operation == "fetch":
            require(not args.bundle, "fetch does not accept a prepared bundle")
            evidence = fetch(args.package, args.workspace.resolve())
        elif args.bundle:
            require(args.digest and HEX64.fullmatch(args.digest) and args.bundle_sha and
                    HEX64.fullmatch(args.bundle_sha), "--bundle requires --digest and --bundle-sha SHA-256")
            evidence = consume_bundle(args.package, args.bundle, args.digest, args.bundle_sha, args.workspace.resolve())
        else:
            evidence = prepare(args.package, args.workspace.resolve())
        if args.operation == "qualify":
            require(args.vix, "qualify requires --vix")
            evidence = qualify(args.package, evidence, args.vix, args.profile)
        print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (LibraryError, OSError, tomllib.TOMLDecodeError, urllib.error.URLError, tarfile.TarError,
            zipfile.BadZipFile, UnicodeError, ValueError) as error:
        print(f"vix-libs: {error}", file=sys.stderr)
        sys.exit(1)
