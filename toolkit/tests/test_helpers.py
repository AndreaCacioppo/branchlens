"""A failed status assertion says why the row has the status it has."""

import os
import tempfile

import pytest

from helpers import assert_status, rows_story

ROWS = {
    "Multi-language analysis (Semgrep)": {
        "status": "NOT POSSIBLE", "reason": "semgrep did not complete",
        "outcome": "", "blocking": False, "evidence": "semgrep.log"},
    "Secrets in the diff": {
        "status": "TESTED", "reason": "", "outcome": "no secret patterns",
        "blocking": False, "evidence": ""},
}


def run_dir_with_log():
    run_dir = tempfile.mkdtemp(prefix="helpers-test-")
    with open(os.path.join(run_dir, "semgrep.log"), "w") as f:
        f.write("".join("line %d\n" % number for number in range(30)))
        f.write("semgrep-core: error while loading shared libraries\n")
    return run_dir


def test_the_message_carries_the_reason_and_the_log_tail():
    with pytest.raises(AssertionError) as failure:
        assert_status(ROWS, "Multi-language analysis (Semgrep)", "TESTED",
                      run_dir_with_log())
    message = str(failure.value)
    assert "semgrep did not complete" in message
    assert "error while loading shared libraries" in message
    assert "line 29" in message
    assert "line 5\n" not in message        # only the last 20 lines


def test_a_missing_row_lists_the_rows_there_are():
    with pytest.raises(AssertionError) as failure:
        assert_status(ROWS, "Backend build (Maven)", "TESTED")
    assert "Secrets in the diff" in str(failure.value)


def test_the_run_story_names_only_the_rows_that_kept_it_from_passing():
    story = rows_story(ROWS)
    assert "semgrep did not complete" in story
    assert "Secrets in the diff" not in story
