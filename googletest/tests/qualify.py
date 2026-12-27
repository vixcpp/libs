#!/usr/bin/env python3
"""Qualify GoogleTest sources, four native exports, and independent consumers."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys


def run(logs: Path, label: str, args: list[str], cwd: Path, env: dict[str, str], expected: int = 0) -> str:
    result = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=1200)
    (logs / f"{label}.log").write_text(result.stdout)
    if result.returncode != expected:
        raise RuntimeError(f"{label} failed with status {result.returncode}; see {logs / (label + '.log')}")
    return result.stdout


def create_consumer(source: Path, workspace: Path, env: dict[str, str]) -> Path:
    package = workspace / "package-git"
    shutil.copytree(source, package, symlinks=True)
    contract = (package / "vix.package.toml").read_text()
    integration = contract.split("[integration]", 1)[1]
    (package / "vix.package.toml").write_text('format = 1\n[package]\nsource = "git"\n\n[integration]' + integration)
    subprocess.run(["git", "init", "-q", str(package)], check=True, env=env)
    subprocess.run(["git", "-C", str(package), "add", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(package), "-c", "user.name=Vix Libraries",
                    "-c", "user.email=libs@example.invalid", "commit", "-qm", "qualification source"],
                   check=True, env=env)
    revision = subprocess.check_output(["git", "-C", str(package), "rev-parse", "HEAD"], text=True).strip()
    consumer = workspace / "c"
    consumer.mkdir()
    (consumer / "helper.cpp").write_text("int fixture_value() { return 42; }\n")
    (consumer / "gtest_custom.cpp").write_text('''#include <gtest/gtest.h>
int fixture_value();
class Fixture : public ::testing::Test {};
TEST_F(Fixture, Value) { EXPECT_EQ(fixture_value(), 42); }
int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
''')
    (consumer / "gtest_auto.cpp").write_text('''#include <gtest/gtest.h>
int fixture_value();
class Parameterized : public ::testing::TestWithParam<int> {};
TEST_P(Parameterized, Value) { EXPECT_EQ(fixture_value(), GetParam()); }
INSTANTIATE_TEST_SUITE_P(Consumer, Parameterized, ::testing::Values(42));
''')
    (consumer / "gmock_custom.cpp").write_text('''#include <gmock/gmock.h>
int fixture_value();
struct Service { virtual ~Service() = default; virtual int value() = 0; };
struct MockService : Service { MOCK_METHOD(int, value, (), (override)); };
TEST(MockConsumer, Expectation) {
  MockService service;
  EXPECT_CALL(service, value()).WillOnce(::testing::Return(fixture_value()));
  EXPECT_EQ(service.value(), 42);
}
int main(int argc, char** argv) {
  ::testing::InitGoogleMock(&argc, argv);
  return RUN_ALL_TESTS();
}
''')
    (consumer / "gmock_auto.cpp").write_text('''#include <gmock/gmock.h>
int fixture_value();
struct MockValue { MOCK_METHOD(int, get, (), ()); };
TEST(MockMainConsumer, Expectation) {
  MockValue value;
  EXPECT_CALL(value, get()).WillOnce(::testing::Return(42));
  EXPECT_EQ(value.get(), fixture_value());
}
''')
    (consumer / "failure.cpp").write_text('''#include <gtest/gtest.h>
TEST(ExpectedFailure, PropagatesStatus) { EXPECT_EQ(1, 2); }
int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
''')
    lines = ['format = 1', '[project]', 'name = "googletest-consumer"', 'cxx-standard = "c++20"', '',
             '[[packages]]', 'alias = "google"', 'source = "git"',
             f'repository = "{package.as_uri()}"', f'revision = {{ commit = "{revision}" }}', '']
    cases = [("gtest-custom", "gtest", "gtest_custom.cpp"),
             ("gtest-main", "gtest-main", "gtest_auto.cpp"),
             ("gmock-custom", "gmock", "gmock_custom.cpp"),
             ("gmock-main", "gmock-main", "gmock_auto.cpp"),
             ("expected-failure", "gtest", "failure.cpp")]
    for target, export, source_file in cases:
        lines += ['[[targets]]', f'name = "{target}"', 'kind = "executable"',
                  f'sources = ["{source_file}", "helper.cpp"]', '[[targets.package-uses]]',
                  'package = "google"', f'target = "{export}"', 'visibility = "private"', '']
    for target, _, _ in cases[:-1]:
        lines += ['[[tests]]', f'name = "{target}"', f'target = "{target}"', '']
    (consumer / "vix.toml").write_text("\n".join(lines))
    return consumer


def tsan_runtime_unavailable(workspace: Path, env: dict[str, str]) -> bool:
    probe = workspace / "tsan-runtime-probe.cpp"
    probe.write_text("int main() { return 0; }\n")
    executable = workspace / "tsan-runtime-probe"
    compiler = shlex.split(env.get("CXX", "c++"))
    compiled = subprocess.run([*compiler, "-fsanitize=thread", str(probe), "-o", str(executable)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
    if compiled.returncode:
        return False
    executed = subprocess.run([str(executable)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, timeout=120)
    (workspace / "logs" / "tsan-runtime-probe.log").write_text(executed.stdout)
    return executed.returncode != 0 and "ThreadSanitizer: unexpected memory mapping" in executed.stdout


def require_msvc(root: Path) -> None:
    compiler_files = list((root / ".vix" / "build").rglob("CMakeCXXCompiler.cmake"))
    if not compiler_files or any('set(CMAKE_CXX_COMPILER_ID "MSVC")' not in path.read_text()
                                 for path in compiler_files):
        raise RuntimeError("Native Windows qualification did not select MSVC")


def ctest_passed_count(report: str) -> int:
    match = re.search(r"100% tests passed(?:, 0 tests failed)? out of (\d+)", report)
    if not match or int(match.group(1)) == 0:
        raise RuntimeError("Upstream test count was not confirmed")
    return int(match.group(1))


def main() -> None:
    if os.name == "posix":
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser()
    parser.add_argument("--vix", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--profile", choices=["Both", "Debug", "Release"], default="Both")
    args = parser.parse_args()
    profiles = ("Debug", "Release") if args.profile == "Both" else (args.profile,)
    workspace = args.workspace
    workspace.mkdir(parents=True, exist_ok=False)
    logs = workspace / "logs"
    logs.mkdir()
    env = os.environ.copy()
    for key in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        env[key] = str(workspace / key.lower())
        Path(env[key]).mkdir()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["VIX_REGISTRY_CONFIG"] = str(workspace / "invalid-registry.toml")
    (workspace / "invalid-registry.toml").write_text("invalid Registry configuration [")
    vix = str(args.vix)
    results = {}
    contract_tests = run(logs, "package-contract",
                         [sys.executable, "-m", "unittest", "discover", "-s",
                          str(Path(__file__).parent), "-p", "test_*.py", "-v"],
                         Path(__file__).resolve().parents[2], env)
    count = re.search(r"Ran (\d+) tests?", contract_tests)
    if not count or int(count.group(1)) == 0:
        raise RuntimeError("Package contract tests did not execute")
    results["package_contract_tests"] = int(count.group(1))
    for profile in profiles:
        flags = ["--release"] if profile == "Release" else []
        run(logs, f"native-{profile.lower()}", [vix, "build", "--jobs", "4", *flags], args.source, env)
        if os.name == "nt":
            require_msvc(args.source)
        results[f"native_{profile.lower()}"] = "passed"
    consumer = create_consumer(args.prepared, workspace, env)
    run(logs, "consumer-update", [vix, "update"], consumer, env)
    run(logs, "consumer-install", [vix, "install"], consumer, env)
    run(logs, "consumer-offline", [vix, "install", "--offline"], consumer, env)
    for profile in profiles:
        flags = ["--release"] if profile == "Release" else ["--diagnostics=off"]
        run(logs, f"consumer-build-{profile.lower()}", [vix, "build", "--jobs", "4",
            *(["--release"] if profile == "Release" else [])], consumer, env)
        if os.name == "nt":
            require_msvc(consumer)
        tested = run(logs, f"consumer-tests-{profile.lower()}", [vix, "test", *flags], consumer, env)
        require_count = re.search(r"Finished (\d+) passed, (\d+) failed", tested)
        if not require_count or (int(require_count.group(1)), int(require_count.group(2))) != (4, 0):
            raise RuntimeError(f"Expected four passing consumer tests in {profile}")
        for label in ("gtest-custom", "gtest-main", "gmock-custom", "gmock-main"):
            output = run(logs, f"consumer-{profile.lower()}-{label}",
                         [vix, "run", label, *(["--release"] if profile == "Release" else ["--diagnostics=off"])],
                         consumer, env)
            if not re.search(r"Running [1-9][0-9]* test", output):
                raise RuntimeError(f"{label} did not execute a GoogleTest case in {profile}")
        failed = run(logs, f"consumer-failure-{profile.lower()}", [vix, "run", "expected-failure",
                     *(["--release"] if profile == "Release" else ["--diagnostics=off"])],
                     consumer, env, expected=1)
        if "[  FAILED  ] ExpectedFailure.PropagatesStatus" not in failed or "program exited with status 1" not in failed:
            raise RuntimeError(f"Intentional GoogleTest failure was not observed in {profile}")
        run(logs, f"consumer-warm-{profile.lower()}", [vix, "build", "--jobs", "4", *(["--release"] if profile == "Release" else [])], consumer, env)
        results[f"consumer_{profile.lower()}"] = "passed"
        if profile == "Debug" and sys.platform.startswith(("linux", "darwin")):
            for mode in ("asan", "ubsan", "san", "tsan"):
                label = f"consumer-sanitizer-{mode}"
                process = subprocess.run([vix, "test", "--" + mode], cwd=consumer, env=env,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, timeout=1200)
                (logs / (label + ".log")).write_text(process.stdout)
                match = re.search(r"Finished (\d+) passed, (\d+) failed", process.stdout)
                if process.returncode == 0 and match and (int(match.group(1)), int(match.group(2))) == (4, 0):
                    results[f"sanitizer_{mode}"] = "passed"
                elif mode == "tsan" and "ThreadSanitizer: unexpected memory mapping" in process.stdout and \
                        tsan_runtime_unavailable(workspace, env):
                    results[f"sanitizer_{mode}"] = "unavailable: host ThreadSanitizer memory mapping"
                else:
                    raise RuntimeError(f"{mode} consumer qualification failed; see {logs / (label + '.log')}")
    upstream = args.source / "upstream"
    for profile in profiles:
        build = workspace / f"upstream-build-{profile.lower()}"
        run(logs, f"upstream-config-{profile.lower()}", ["cmake", "-S", str(upstream), "-B", str(build),
            f"-DCMAKE_BUILD_TYPE={profile}", "-Dgtest_build_tests=ON", "-Dgmock_build_tests=ON",
            f"-DPython3_EXECUTABLE={sys.executable}", f"-DPYTHON_EXECUTABLE={sys.executable}"], workspace, env)
        run(logs, f"upstream-build-{profile.lower()}", ["cmake", "--build", str(build), "--config", profile,
            "--parallel", "4"], workspace, env)
        report = run(logs, f"upstream-test-{profile.lower()}", ["ctest", "--test-dir", str(build),
            "-C", profile, "--output-on-failure", "--parallel", "4", "--no-tests=error"], workspace, env)
        results[f"upstream_{profile.lower()}_tests"] = ctest_passed_count(report)
    (workspace / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
