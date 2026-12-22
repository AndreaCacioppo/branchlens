"""Tests of the repository under check: a failure blocks only when the change
causes it, a broken frontend step does not stop the Java build, and Maven works
when ~/.m2 cannot be written.

Maven never runs here: a fake `mvn` first on PATH writes the test reports. The
tests listed in the repository's failing.txt fail, the others pass."""

import os
import stat
import sys
import tempfile

from helpers import (TOOLKIT_DIR, assert_status, make_repo, rows_story,
                     run_gate, write)
from test_java_floor import BUILD, JAVA_CLASS, POM, TESTS, needs_semgrep

sys.path.insert(0, os.path.join(TOOLKIT_DIR, "checks"))
import gate  # noqa: E402

FRONTEND_ERROR = ("[ERROR] Failed to execute goal com.github.eirslett:"
                  "frontend-maven-plugin:1.12.1:install-node-and-yarn on "
                  "project app: Could not download Yarn: 404")

FAKE_MVN = """#!%s
import os, sys
if os.path.exists("frontend.txt") and "-Dskip.yarn=true" not in sys.argv:
    print(%r)
    sys.exit(1)
if "test" not in sys.argv:
    sys.exit(0)
failing = open("failing.txt").read().split()
os.makedirs("target/surefire-reports", exist_ok=True)
with open("target/surefire-reports/TEST-all.xml", "w") as report:
    report.write("<testsuite>")
    for name in ("OldTest", "NewTest", "GoodTest"):
        report.write('<testcase classname="org.example.%%s" name="works">' %% name)
        if name in failing:
            report.write('<failure message="no"/>')
        report.write("</testcase>")
    report.write("</testsuite>")
sys.exit(1 if failing else 0)
"""


def run_java_gate(failing_before, failing_after, frontend=False):
    files = {"pom.xml": POM, "failing.txt": failing_before}
    if frontend:
        files["frontend.txt"] = "yes"

    def change(repo):
        write(repo, "src/main/java/org/example/App.java", JAVA_CLASS)
        write(repo, "failing.txt", failing_after)
    bin_dir = tempfile.mkdtemp(prefix="fake-mvn-")
    script = os.path.join(bin_dir, "mvn")
    with open(script, "w") as f:
        f.write(FAKE_MVN % (sys.executable, FRONTEND_ERROR))
    os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR)
    path = bin_dir + os.pathsep + os.environ.get("PATH", "")
    return run_gate(make_repo(files, change), extra_env={"PATH": path})


@needs_semgrep
def test_old_java_failures_do_not_block_and_are_named():
    code, rows, run_dir = run_java_gate("OldTest", "OldTest", frontend=True)
    assert_status(rows, BUILD, "TESTED", run_dir)
    assert "frontend steps skipped" in rows[BUILD]["outcome"]
    assert_status(rows, TESTS, "TESTED", run_dir)
    assert "1 already failing before this change" in rows[TESTS]["outcome"]
    assert code == 0, rows_story(rows, run_dir)
    with open(os.path.join(run_dir, "verdict.txt"), encoding="utf-8") as f:
        assert "org.example.OldTest.works" in f.read()


@needs_semgrep
def test_a_new_java_failure_blocks_even_next_to_an_old_one():
    code, rows, run_dir = run_java_gate("OldTest", "OldTest NewTest")
    assert "1 failing test(s): org.example.NewTest.works" in rows[TESTS]["outcome"]
    assert code == 1, rows_story(rows, run_dir)


@needs_semgrep
def test_only_new_python_failures_block():
    broken = "def test_old():\n    assert False\n"

    def add_passing(repo):
        write(repo, "test_more.py", "def test_new():\n    assert True\n")

    def add_failing(repo):
        write(repo, "test_more.py", "def test_new():\n    assert False\n")
    area = "Python tests (pytest)"
    code, rows, run_dir = run_gate(make_repo({"test_old.py": broken}, add_passing))
    assert "1 already failing before this change" in rows[area]["outcome"]
    assert code == 0, rows_story(rows, run_dir)
    code, rows, run_dir = run_gate(make_repo({"test_old.py": broken}, add_failing))
    assert "1 failing test(s): test_more::test_new" in rows[area]["outcome"]
    assert code == 1, rows_story(rows, run_dir)


def test_every_failure_is_new_when_the_base_could_not_be_tested():
    checker = gate.Gate("/nonexistent", "main")
    new, old = checker.split_failures({("a", "one")}, None, "base.log")
    assert (new, old) == ([("a", "one")], [])
    assert "base.log" in checker.notes[0]


def test_maven_writes_elsewhere_only_when_the_cache_is_read_only(
        monkeypatch, tmp_path):
    cache = tmp_path / ".m2" / "repository"
    cache.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("JAVA_TOOL_OPTIONS", raising=False)
    checker = gate.Gate("/nonexistent", "main")
    checker.tmp_dir = str(tmp_path / "scratch")
    command, environment = checker.prepare_maven()
    assert command == ["mvn", "-B"]
    # tests write to the gate's temporary folder and open no window
    assert environment["JAVA_TOOL_OPTIONS"] == (
        "-Djava.io.tmpdir=%s/java-tmp -Djava.awt.headless=true"
        % checker.tmp_dir)
    monkeypatch.setattr(gate, "folder_is_writable", lambda path: False)
    command, _environment = checker.prepare_maven()
    assert "-Dmaven.repo.local.tail=" + str(cache) in command


def test_a_frontend_failure_is_told_from_other_failures():
    assert gate.frontend_step_failed(FRONTEND_ERROR)
    assert not gate.frontend_step_failed(
        "[ERROR] Failed to execute goal org.apache.maven.plugins:"
        "maven-compiler-plugin:3.8.0:compile on project app")
    assert not gate.frontend_step_failed(
        "[INFO] --- frontend-maven-plugin:1.12.1:yarn (yarn install) ---")
