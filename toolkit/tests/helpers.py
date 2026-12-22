"""Shared helpers for the end-to-end tests: throwaway git repositories and a
real gate run on them."""

import json
import os
import shutil
import subprocess
import sys
import tempfile

TOOLKIT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.path.join(TOOLKIT_DIR, "checks", "gate.py")


def sandbox_exec_works():
    """True when sandbox-exec can apply a profile here. Inside another
    sandbox (a sandboxed Claude Code session) it cannot nest and exits 71,
    so the tests of PREFLIGHT_SANDBOX=1 would prove nothing."""
    if sys.platform != "darwin" or shutil.which("sandbox-exec") is None:
        return False
    result = subprocess.run(
        ["sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
        capture_output=True)
    return result.returncode == 0


def git(repo, *args):
    subprocess.run(
        ["git", "-C", repo, "-c", "user.name=test",
         "-c", "user.email=test@example.invalid"] + list(args),
        check=True, capture_output=True)


def write(repo, relative_path, content):
    path = os.path.join(repo, relative_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(content, bytes) else "w"
    with open(path, mode) as f:
        f.write(content)


def make_repo(main_files, change):
    """main_files: {path: content} committed on main. change: a function
    that edits the repository on the feature branch. Returns the path."""
    repo = tempfile.mkdtemp(prefix="gate-test-")
    git(repo, "init", "-q", "-b", "main")
    write(repo, "README.md", "fixture\n")
    for relative_path, content in main_files.items():
        write(repo, relative_path, content)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "main")
    git(repo, "checkout", "-qb", "feature")
    change(repo)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "feature")
    return repo


def row_story(rows, area, run_dir=None):
    """A failure message for one row: its status, reason and outcome, and,
    with run_dir, the last 20 lines of its evidence file (semgrep.log for a
    Semgrep row that could not run)."""
    if area not in rows:
        return "no row %r; the rows are: %s" % (area, ", ".join(sorted(rows)))
    row = rows[area]
    text = "%s: %s; reason: %s; outcome: %s" % (
        area, row["status"], row["reason"] or "-", row["outcome"] or "-")
    evidence = row.get("evidence") or "-"
    if run_dir and evidence != "-":
        path = os.path.join(run_dir, evidence)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                last_lines = f.read().splitlines()[-20:]
            text += "\nlast lines of %s:\n%s" % (evidence,
                                                 "\n".join(last_lines))
    return text


def rows_story(rows, run_dir=None):
    """A failure message for a run that should have passed: every row that
    is NOT POSSIBLE, PARTIAL or blocking, told by row_story."""
    stories = []
    for area in sorted(rows):
        row = rows[area]
        if row["status"] in ("NOT POSSIBLE", "PARTIAL") \
                or row["blocking"] is True:
            stories.append(row_story(rows, area, run_dir))
    return "\n".join(stories) or "no row is NOT POSSIBLE, PARTIAL or blocking"


def assert_status(rows, area, expected, run_dir=None):
    """Asserts a row's status. When it fails, the message says why the row
    has the status it has, instead of only that it differs."""
    assert area in rows, row_story(rows, area, run_dir)
    assert rows[area]["status"] == expected, row_story(rows, area, run_dir)


def run_gate(repo, git_config=None, extra_args=(), gate=GATE, base="main",
             cwd=None, extra_env=None):
    """Runs the gate; returns (exit code, {area: row}, run directory).
    git_config: {key: value} applied to every git command the gate runs, as
    if it were in the user's ~/.gitconfig. gate: another copy of gate.py."""
    reports = tempfile.mkdtemp(prefix="gate-reports-")
    environment = dict(os.environ, PREFLIGHT_REPORTS_DIR=reports,
                       **(extra_env or {}))
    for index, (key, value) in enumerate((git_config or {}).items()):
        environment["GIT_CONFIG_KEY_%d" % index] = key
        environment["GIT_CONFIG_VALUE_%d" % index] = value
        environment["GIT_CONFIG_COUNT"] = str(index + 1)
    command = [sys.executable, gate, "check", repo]
    if base:
        command.append(base)
    result = subprocess.run(command + list(extra_args), cwd=cwd,
                            capture_output=True, text=True, env=environment)
    run_dirs = [name for name in os.listdir(reports)
                if os.path.isdir(os.path.join(reports, name))]
    assert len(run_dirs) == 1, result.stdout + result.stderr
    run_dir = os.path.join(reports, run_dirs[0])
    with open(os.path.join(run_dir, "verdict.json")) as f:
        verdict = json.load(f)
    rows = {area["area"]: area for area in verdict["areas"]}
    return result.returncode, rows, run_dir
