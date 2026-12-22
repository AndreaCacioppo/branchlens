"""Open items from the November 2026 review: expected-failure markers on
security tests, and a Trivy run on its cached database stated in the row.
The new token shapes are in test_secret_patterns.py."""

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

SECURITY_TESTS = "Security tests in the diff"
TRIVY = "Dependencies (Trivy)"

needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None,
                                   reason="semgrep is not installed")


def test_expected_failure_markers_count_as_disabling():
    for line in ("@pytest.mark.xfail(reason='flaky')",
                 "    pytest.xfail('later')",
                 "@unittest.expectedFailure",
                 "@pytest.mark.skip"):
        assert gate.SKIP_MARKER_RE.search(line), line
    for line in ("def test_xfailure_is_counted():",
                 "expectedFailures = 0"):
        assert not gate.SKIP_MARKER_RE.search(line), line


@needs_semgrep
def test_an_xfail_on_a_security_test_blocks():
    security_test = "def test_admin_only():\n    assert True\n"

    def change(repo):
        write(repo, "tests/test_security_admin.py",
              "import pytest\n\n\n@pytest.mark.xfail\n" + security_test)
    code, rows, run_dir = run_gate(make_repo(
        {"tests/test_security_admin.py": security_test}, change))
    assert rows[SECURITY_TESTS]["blocking"] is True, \
        rows_story(rows, run_dir)
    assert code == 1


FAKE_TRIVY = """#!/bin/sh
# fails to update its database unless --skip-db-update is given; then
# writes a report with no vulnerability to the --output file
output=""
cached=no
for argument in "$@"; do
    if [ "$previous" = "--output" ]; then output="$argument"; fi
    if [ "$argument" = "--skip-db-update" ]; then cached=yes; fi
    if [ "$argument" = "--version" ]; then echo "Version: 0.0-fake"; exit 0; fi
    previous="$argument"
done
if [ "$cached" = no ]; then
    echo "FATAL: failed to download the vulnerability DB" >&2
    exit 1
fi
echo '{"Results": []}' > "$output"
"""


def fake_trivy():
    bin_dir = tempfile.mkdtemp(prefix="fake-trivy-")
    script = os.path.join(bin_dir, "trivy")
    with open(script, "w") as f:
        f.write(FAKE_TRIVY)
    os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR)
    return bin_dir


@needs_semgrep
def test_a_trivy_run_on_its_cached_database_says_so():
    def change(repo):
        write(repo, "requirements.txt", "requests==2.31.0\n")
    path = fake_trivy() + os.pathsep + os.environ.get("PATH", "")
    code, rows, run_dir = run_gate(make_repo({}, change),
                                   extra_env={"PATH": path})
    assert_status(rows, TRIVY, "TESTED", run_dir)
    assert "cached copy (--skip-db-update)" in rows[TRIVY]["outcome"]
    assert "trivy-head-attempt1.log" in rows[TRIVY]["outcome"]
    assert os.path.isfile(os.path.join(run_dir, "trivy-head-attempt1.log"))
