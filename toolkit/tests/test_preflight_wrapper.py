"""preflight.sh runs the gate with the toolkit's .venv/bin/python3 when it
exists, and with python3 from the PATH otherwise."""

import os
import shutil
import subprocess
import sys
import tempfile

from helpers import TOOLKIT_DIR


def copy_toolkit():
    copy = tempfile.mkdtemp(prefix="toolkit-copy-")
    shutil.copytree(os.path.join(TOOLKIT_DIR, "checks"),
                    os.path.join(copy, "checks"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(os.path.join(TOOLKIT_DIR, "preflight.sh"), copy)
    return copy


def add_recording_venv(toolkit, marker):
    """A .venv/bin/python3 that notes it was used, then runs this
    interpreter with the same arguments."""
    bin_dir = os.path.join(toolkit, ".venv", "bin")
    os.makedirs(bin_dir)
    python = os.path.join(bin_dir, "python3")
    with open(python, "w") as f:
        f.write("#!/bin/sh\necho used > '%s'\nexec '%s' \"$@\"\n"
                % (marker, sys.executable))
    os.chmod(python, 0o755)


def run_wrapper(toolkit):
    # no arguments: the gate stops at once with a usage error (exit 4)
    return subprocess.run(["sh", os.path.join(toolkit, "preflight.sh")],
                          capture_output=True, text=True)


def test_the_toolkit_venv_is_preferred():
    toolkit = copy_toolkit()
    marker = os.path.join(tempfile.mkdtemp(prefix="marker-"), "used.txt")
    add_recording_venv(toolkit, marker)
    result = run_wrapper(toolkit)
    assert result.returncode == 4, result.stdout + result.stderr
    assert os.path.exists(marker)


def test_without_a_venv_python3_from_the_path_runs():
    toolkit = copy_toolkit()
    result = run_wrapper(toolkit)
    assert result.returncode == 4, result.stdout + result.stderr
    assert "usage" in (result.stdout + result.stderr).lower()
