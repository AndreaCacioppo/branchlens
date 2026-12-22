"""PREFLIGHT_SANDBOX=1 inside another sandbox: sandbox-exec cannot nest,
exits 71 and runs nothing. The rows must say so instead of blaming missing
dependencies. A fake sandbox-exec plays that failure."""

import os
import shutil
import stat
import sys
import tempfile

import pytest

from helpers import TOOLKIT_DIR, assert_status, make_repo, run_gate, write

sys.path.insert(0, os.path.join(TOOLKIT_DIR, "checks"))
import gate  # noqa: E402

NESTED_OUTPUT = "sandbox-exec: sandbox_apply: Operation not permitted\n"
WRAPPED = ["sandbox-exec", "-p", "(version 1)", "mvn", "-B", "test"]


def test_a_nested_sandbox_exec_failure_is_recognised():
    assert gate.sandbox_exec_failed(WRAPPED, 71, NESTED_OUTPUT)
    # exit 71 from a command that was not wrapped is the command's own
    assert not gate.sandbox_exec_failed(["mvn", "-B", "test"], 71, "")
    assert not gate.sandbox_exec_failed(WRAPPED, 0, "[INFO] BUILD SUCCESS\n")


def test_maven_gets_the_nested_sandbox_reason():
    assert gate.maven_sandbox_reason(WRAPPED, 71, NESTED_OUTPUT) \
        == gate.NESTED_SANDBOX_REASON
    assert gate.maven_sandbox_reason(
        ["mvn"], 1, "x: Operation not permitted\n") \
        == gate.SANDBOXED_MAVEN_REASON
    assert gate.maven_sandbox_reason(["mvn"], 1, "Connection refused\n") \
        is None


def fake_sandbox_exec():
    bin_dir = tempfile.mkdtemp(prefix="fake-sandbox-exec-")
    script = os.path.join(bin_dir, "sandbox-exec")
    with open(script, "w") as f:
        f.write("#!/bin/sh\necho '%s' >&2\nexit 71\n" % NESTED_OUTPUT.strip())
    os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR)
    return bin_dir


@pytest.mark.skipif(sys.platform != "darwin"
                    or shutil.which("semgrep") is None,
                    reason="PREFLIGHT_SANDBOX is macOS-only; semgrep needed")
def test_the_pytest_row_names_the_nested_sandbox():
    def change(repo):
        write(repo, "tests/test_ok.py", "def test_ok():\n    assert True\n")
    path = fake_sandbox_exec() + os.pathsep + os.environ.get("PATH", "")
    _code, rows, run_dir = run_gate(
        make_repo({}, change),
        extra_env={"PREFLIGHT_SANDBOX": "1", "PATH": path})
    pytest_area = "Python tests (pytest)"
    assert_status(rows, pytest_area, "NOT POSSIBLE", run_dir)
    assert "sandbox-exec cannot nest" in rows[pytest_area]["reason"]
