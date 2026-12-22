#!/bin/sh
# ============================================================================
# preflight.sh — entry point of the slim mechanical gate (phase 1).
#
# All the logic lives in checks/gate.py (Python, diff-scoped, no baseline);
# this wrapper only keeps the historical command line stable:
#
#   ./preflight.sh check <repository> [base-ref] [--worktree]
#   ./preflight.sh run <repository> [base-ref]    (gate, then the LLM review)
#
# Exit codes: 0 PASSED (READY TO PUBLISH for run), 1 FAILED, 2 INCONCLUSIVE,
# 4 usage error.
# ============================================================================

set -u

TOOLKIT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# The toolkit's own environment when it has one, else python3 from the PATH.
# The gate runs pytest with the interpreter that runs it, and Homebrew's
# python3 refuses `pip install pytest`; a .venv here can hold it:
#   uv venv .venv && uv pip install --python .venv/bin/python3 pytest
# ([ -x FILE ] is true when FILE exists and is executable.)
PYTHON=python3
if [ -x "$TOOLKIT_DIR/.venv/bin/python3" ]; then
    PYTHON="$TOOLKIT_DIR/.venv/bin/python3"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "preflight ERROR: python3 not found" >&2
    exit 4
fi

if [ ! -f "$TOOLKIT_DIR/checks/gate.py" ]; then
    echo "preflight ERROR: checks/gate.py not found next to this script" >&2
    exit 4
fi

# "run": the gate, then the LLM review through a headless claude session
if [ "${1:-}" = "run" ]; then
    shift
    exec "$PYTHON" "$TOOLKIT_DIR/checks/pipeline.py" "$@"
fi

exec "$PYTHON" "$TOOLKIT_DIR/checks/gate.py" "$@"
