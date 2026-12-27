#!/usr/bin/env python3
"""Verify the published GoogleTest package from a fresh Registry consumer."""

import argparse
import os
from pathlib import Path
import subprocess
import tomllib


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vix", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    project = args.workspace / "consumer"
    project.mkdir()
    (project / "gtest.cpp").write_text('#include <gtest/gtest.h>\nTEST(Registry, GoogleTest) { EXPECT_EQ(2 + 2, 4); }\n')
    (project / "gmock.cpp").write_text('#include <gmock/gmock.h>\n'
                                         'struct Mock { MOCK_METHOD(int, get, (), ()); };\n'
                                         'TEST(Registry, GoogleMock) { Mock value; EXPECT_CALL(value, get()).WillOnce(::testing::Return(4)); EXPECT_EQ(value.get(), 4); }\n')
    (project / "vix.toml").write_text('format = 1\n[project]\nname = "registry-verification"\n'
                                       'cxx-standard = "c++20"\n')
    environment = os.environ.copy()
    environment["GIT_ALLOW_PROTOCOL"] = "file"
    for key in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        environment[key] = str(args.workspace / key.lower())
        Path(environment[key]).mkdir()
    def execute(*values: str) -> str:
        result = subprocess.run((str(args.vix), *values), cwd=project, env=environment, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
        if result.returncode:
            raise RuntimeError(f"Registry verification failed: {values[0]}: {result.stdout}")
        return result.stdout
    execute("add", "libs/googletest", "--version", f"exact={args.version}")
    manifest = project / "vix.toml"
    text = manifest.read_text()
    parsed = tomllib.loads(text)
    packages = parsed.get("packages", [])
    if len(packages) != 1 or packages[0].get("publisher") != "libs" or packages[0].get("name") != "googletest":
        raise RuntimeError("Registry add resolved an unexpected package")
    alias = packages[0]["alias"]
    for target, source, export in (("gtest_consumer", "gtest.cpp", "gtest-main"),
                                   ("gmock_consumer", "gmock.cpp", "gmock-main")):
        text += f'\n[[targets]]\nname = "{target}"\nkind = "executable"\nsources = ["{source}"]\n'
        text += f'[[targets.package-uses]]\npackage = "{alias}"\ntarget = "{export}"\nvisibility = "private"\n'
        text += f'\n[[tests]]\nname = "{target}"\ntarget = "{target}"\n'
    manifest.write_text(text)
    execute("install")
    execute("build", "--release")
    tested = execute("test", "--release")
    if "Finished 2 passed, 0 failed" not in tested:
        raise RuntimeError("Registry consumer tests did not both execute")
    execute("build", "--release")
    execute("install", "--offline")


if __name__ == "__main__":
    main()
