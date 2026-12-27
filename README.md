# Vix Libraries

Vix Libraries maintains integration recipes and qualification for third-party C and C++ libraries published under the `libs` namespace in the official Vix Registry. Upstream authors own their source and releases. This repository owns acquisition pins, Vix manifests, optional reviewed patches, and tests. The Registry preserves the published package.

The first recipe is `libs/googletest@1.17.0`, containing GoogleTest and GoogleMock. The repository does not store upstream source, downloaded archives, caches, or compiled binaries.

## Requirements

- Python 3.11 or newer (`tomllib` is required)
- Git, CMake, a supported C++ toolchain, and Vix
- A Vix executable built from an identified revision; the workflows pin `vixcpp/vix` to `df6e3412dee0113b9ea91dc335aa8ebd130a566b`

The installed Vix 3.0.2 command is not used as proof of Vix 3.0.3 qualification. No Vix 3.0.3 distribution is claimed here.

## Commands

Run the tool with an explicit Python 3.11+ interpreter:

```sh
python3.12 scripts/libs.py discover
python3.12 scripts/libs.py validate googletest
python3.12 scripts/libs.py fetch googletest --workspace /path/to/work
python3.12 scripts/libs.py prepare googletest --workspace /path/to/work
python3.12 scripts/libs.py qualify googletest --workspace /path/to/work --vix /path/to/vix
python3.12 scripts/libs.py check-updates googletest
python3.12 -m unittest discover -s tests -v
```

`prepare` prints the path and SHA-256 of a deterministic `prepared.tar` bundle, along with the source and prepared-tree digests. `qualify` builds a copy, runs package-specific tests, and leaves the prepared source untouched. The `verify` command is for a package that has **actually been published**: it uses an isolated Vix state, runs `vix add libs/googletest --version exact=1.17.0`, installs and tests Registry consumers, repeats a warm build, then checks offline installation.

The `publish` command is a dry run unless `--execute` is supplied. A real publication requires explicit publisher authorization and `VIX_REGISTRY_TOKEN`. The GitHub publish workflow additionally requires a successful qualification workflow for the exact `main` commit and an administratively enabled, protected `registry-publish` environment. Registry publication has not been authorized for this initial package.

## Recipe and integrity

Each package directory contains `source.toml`, `vix.toml`, `vix.package.toml`, and package-specific tests. `source.toml` is an infrastructure recipe, not a Vix manifest extension. Its versioned format supports exact Git commits under version tags and HTTPS archives pinned by SHA-256. The `license-files` list names upstream notices that must survive acquisition and updates. Unknown fields, credential-bearing URLs, moving Git branches, missing hashes, unsafe archive entries, and conflicting Windows paths are rejected.

`VIX-LIBS-TREE-v1` hashes the sorted relative paths of directories, regular files, and permitted relative symlinks. Each entry contributes an eight-byte big-endian UTF-8 path length, the path, an entry kind (`dir`, `file`, `exec`, or `link`), a NUL byte, an eight-byte big-endian content length, and exact file bytes or symlink-target bytes. The digest begins with `VIX-LIBS-TREE-v1` followed by NUL. Executable modes are significant and travel with the source bundle for Windows, where the file system may not expose POSIX execute bits. Timestamps, absolute workspace paths, local Git metadata, caches, and build outputs are excluded. Vix remains responsible for its own canonical package-content identity.

Every operation has a separate workspace under `operations/`. Verified download and Git-object caches live under `cache/`; cached content is checked again before use. Acquired upstream source is kept under `upstream/`. Its verified bytes are copied, unchanged, under `prepared/upstream/`, with Vix manifests at the package root. This layout avoids an ambiguous root containing both upstream `CMakeLists.txt` and `vix.toml`. Build and qualification outputs live outside the prepared source. A patch, if one becomes necessary, must be pinned by SHA-256 in `source.toml`, apply cleanly to the exact pinned upstream tree, and be reviewed and tested. There is no patch for GoogleTest 1.17.0.

## Adding a library

Add a directory with a pinned `source.toml`, native Vix manifests, and `tests/qualify.py` plus `tests/verify.py`. The common tool discovers recipes without a code change. The qualification workflow selects changed packages and their known in-repository consumers; common infrastructure changes select all packages. The preparation job transfers one verified source bundle to the platform jobs, which check its digest before building. A documentation-only change can skip package builds.

Linux Debug qualification also runs ASan, UBSan, SAN, and TSan consumers. If the host ThreadSanitizer runtime rejects even a minimal independent program with an unexpected memory mapping, the result is recorded as unavailable rather than qualified. The daily update workflow checks stable upstream tags and proposes version, commit, tree, and digest changes in a Pull Request. It does not publish or modify `main` directly. License changes, changed source layout, and existing patches require manual review. Update Pull Requests run the qualification workflow.

## Publication limits

The public Registry metadata currently does not establish whether `libs` has publisher authorization. The `registry-publish` GitHub environment is restricted to `main`, requires a human reviewer, and disallows administrator bypass. Publication also requires the repository variable `REGISTRY_PUBLISH_ENABLED=true`; the workflow fails closed while this gate is absent. Do not place Registry credentials in qualification jobs. The real publication must be approved separately, and the post-publication Registry installation must succeed before the package is described as distributed.

Vix currently has no separate packaging revision for a published version. A conflicting change to `libs/googletest@1.17.0` cannot be released under the same identity. This infrastructure has no selected repository license; the upstream GoogleTest BSD-3-Clause license remains in the prepared package.

The pinned Vix CLI on Windows cannot reopen a materialized package file when its absolute path exceeds the legacy Windows path limit. An offline reinstall failed with a 269-character path after the first install had succeeded through a shorter staging path. A native consumer build also failed when a generated MSVC object path reached approximately 264 characters. Operations use compact random directory names with collision retries; Windows CI uses a short operation root, explicitly selects MSVC, and checks the CMake compiler identity. It qualifies that path range; arbitrary long project roots remain unqualified until Vix fixes this backend limitation.
