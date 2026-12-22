"""A Java repository whose code was never built or tested must not end
green: a sandboxed session (Maven denied access to ~/.m2), or a build and
tests that could not run at all, make the verdict INCONCLUSIVE.

Maven itself never runs here: the unit tests feed the gate fake Maven
output, and the end-to-end tests put a fake `mvn` script first on PATH."""

import os
import shutil
import stat
import sys
import tempfile

import pytest

from helpers import (TOOLKIT_DIR, assert_status, make_repo, rows_story,
                     run_gate, write)

sys.path.insert(0, os.path.join(TOOLKIT_DIR, "checks"))
import gate  # noqa: E402
import verdict  # noqa: E402

BUILD = "Backend build (Maven)"
TESTS = "Backend tests (Surefire)"
SECURITY = "Java security tests"
FLOOR = gate.JAVA_FLOOR_AREA

# What a sandboxed Claude Code session made Maven print in real runs
# (paths shortened).
SANDBOXED_OUTPUT = (
    "[ERROR] Internal error: java.io.UncheckedIOException: Failed to open "
    "file channel for 'NamedLockKey{name='file:///Users/someone/.m2/"
    "repository/.locks/artifact~org.example~parent~pom~1.0.lock'}'\n"
    "Caused by: java.nio.file.FileSystemException: /Users/someone/.m2/"
    "repository/.locks: Operation not permitted\n")
LOCK_ONLY_OUTPUT = (
    "[ERROR] Could not acquire write lock for "
    "'/Users/someone/.m2/repository/org/example/lib/1.0/lib-1.0.jar'\n")
NETWORK_OUTPUT = (
    "[ERROR] Failed to execute goal on project app: Could not resolve "
    "dependencies for project org.example:app:jar:1.0: Could not transfer "
    "artifact org.example:lib:jar:1.0 from/to central: Connection refused\n")


def test_the_sandbox_signature_is_recognised():
    assert gate.maven_was_sandboxed(SANDBOXED_OUTPUT)
    assert gate.maven_was_sandboxed(LOCK_ONLY_OUTPUT)
    assert not gate.maven_was_sandboxed(NETWORK_OUTPUT)
    assert not gate.maven_was_sandboxed("[INFO] BUILD SUCCESS\n")


def maven_rows(statuses):
    """Three Maven rows in the gate's list form, with these statuses."""
    rows = []
    for area, status in zip((BUILD, TESTS, SECURITY), statuses):
        rows.append([area, status, "-", "a reason", "-", "-", "-", "-", "-"])
    return rows


def floor_rows(checker, statuses):
    checker.rows = maven_rows(statuses)
    checker.check_java_floor(list(checker.rows))
    return [row for row in checker.rows if row[0] == FLOOR]


def test_the_floor_is_added_only_when_nothing_java_ran():
    checker = gate.Gate("/nonexistent", "main")
    assert len(floor_rows(checker, ["NOT POSSIBLE"] * 3)) == 1
    assert floor_rows(checker, ["TESTED", "NOT POSSIBLE",
                                "NOT POSSIBLE"]) == []
    assert floor_rows(checker, ["NOT APPLICABLE"] * 3) == []
    assert floor_rows(checker, ["TESTED", "TESTED", "NOT APPLICABLE"]) == []


def test_a_sandbox_signature_adds_the_floor_even_after_a_build():
    checker = gate.Gate("/nonexistent", "main")
    checker.maven_sandbox = (gate.SANDBOXED_MAVEN_REASON, "mvn-test.log")
    floor = floor_rows(checker, ["TESTED", "NOT POSSIBLE", "NOT POSSIBLE"])
    assert len(floor) == 1
    assert floor[0][3].startswith("sandboxed session: run the gate from a "
                                  "terminal")
    assert floor[0][8] == "mvn-test.log"


def as_verdict_rows(gate_rows):
    return [dict(zip(verdict.FIELDS, row)) for row in gate_rows]


def test_the_floor_turns_a_green_into_inconclusive():
    core = [
        ["Multi-language analysis (Semgrep)", "TESTED", "1 code files", "-",
         "no new findings", "none", "0/0/0/0", "no", "-"],
        ["Secrets in the diff", "TESTED", "3 added lines", "-",
         "no secret patterns", "none", "0/0/0/0", "no", "-"],
    ]
    java = maven_rows(["NOT POSSIBLE"] * 3)
    # without the floor the three Maven rows are only a caveat
    word, code, _summary = verdict.derive(as_verdict_rows(core + java))
    assert (word, code) == ("PASSED", 0)
    checker = gate.Gate("/nonexistent", "main")
    checker.rows = list(java)
    checker.check_java_floor(java)
    word, code, _summary = verdict.derive(as_verdict_rows(core
                                                          + checker.rows))
    assert (word, code) == ("INCONCLUSIVE", 2)


# ---- end to end, with a fake mvn ---------------------------------------

needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None,
                                   reason="semgrep is not installed")

POM = ("<project><modelVersion>4.0.0</modelVersion>"
       "<groupId>org.example</groupId><artifactId>app</artifactId>"
       "<version>1.0</version></project>\n")
JAVA_CLASS = ("package org.example;\n\npublic class App {\n"
              "    public int add(int a, int b) { return a + b; }\n}\n")


def fake_mvn(output):
    """A directory holding an `mvn` that prints output and exits 1."""
    bin_dir = tempfile.mkdtemp(prefix="fake-mvn-")
    output_file = os.path.join(bin_dir, "output.txt")
    with open(output_file, "w") as f:
        f.write(output)
    script = os.path.join(bin_dir, "mvn")
    with open(script, "w") as f:
        f.write("#!/bin/sh\ncat '%s'\nexit 1\n" % output_file)
    os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR)
    return bin_dir


def run_with_fake_mvn(output):
    def change(repo):
        write(repo, "src/main/java/org/example/App.java", JAVA_CLASS)
    repo = make_repo({"pom.xml": POM}, change)
    path = fake_mvn(output) + os.pathsep + os.environ.get("PATH", "")
    return run_gate(repo, extra_env={"PATH": path})


@needs_semgrep
def test_a_sandboxed_maven_run_is_inconclusive():
    code, rows, run_dir = run_with_fake_mvn(SANDBOXED_OUTPUT)
    assert_status(rows, BUILD, "NOT POSSIBLE", run_dir)
    assert "sandboxed session" in rows[BUILD]["reason"]
    assert_status(rows, FLOOR, "NOT POSSIBLE", run_dir)
    assert "run the gate from a terminal" in rows[FLOOR]["reason"]
    assert code == 2, rows_story(rows, run_dir)


@needs_semgrep
def test_a_java_repository_nothing_built_or_tested_is_inconclusive():
    code, rows, run_dir = run_with_fake_mvn(NETWORK_OUTPUT)
    assert "sandboxed" not in rows[BUILD]["reason"]
    for area in (BUILD, TESTS, SECURITY):
        assert_status(rows, area, "NOT POSSIBLE", run_dir)
    assert_status(rows, FLOOR, "NOT POSSIBLE", run_dir)
    assert "pom.xml" in rows[FLOOR]["reason"]
    assert code == 2, rows_story(rows, run_dir)
