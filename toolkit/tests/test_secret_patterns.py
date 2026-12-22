"""The secret patterns of the "Secrets in the diff" row, line by line, and
two end-to-end runs: unquoted secrets in YAML and .properties block, and
placeholders and environment references do not.

Every secret-shaped value is built from pieces at run time, so no line of
this file looks like a secret to a scanner."""

import os
import shutil
import sys
import time

import pytest

from helpers import TOOLKIT_DIR, make_repo, run_gate, write

sys.path.insert(0, os.path.join(TOOLKIT_DIR, "checks"))
import gate  # noqa: E402

SECRETS = "Secrets in the diff"

PASSWORD_KEY = "pass" + "word"
TOKEN_KEY = "to" + "ken"
VALUE = "Segr" + "eta2026!"
TOKEN_VALUE = "f8Kq" + "2mZp9xLw"
ASIA_KEY_ID = "AS" + "IA" + "Q" * 16
A3T_KEY_ID = "A3" + "TX" + "Q" * 16
AWS_SECRET = "Zx9" * 13 + "Q"          # 40 characters, mixed case, digits
GITHUB_PAT = ("github" + "_pat_" + "11AB2CD3EF4GH5IJ6KL7MN" + "_"
              + "aB3dE5" * 10)
NPM_TOKEN = "np" + "m_" + "aB3dE5fG7h" * 3 + "Jk9LmN"   # 36 after the prefix
GIT_HASH = "3f2a9c" * 6 + "0b1c"        # 40 characters, lowercase hex


def find(path, line):
    return gate.Gate("/nonexistent", "main").find_secret(line, path)


MUST_BLOCK = [
    ("config/app.yaml", "%s: %s" % (PASSWORD_KEY, VALUE)),
    ("config/app.yaml", "    %s: %s" % (PASSWORD_KEY, VALUE)),
    ("src/main/resources/application.properties",
     "spring.datasource.%s=%s" % (PASSWORD_KEY, VALUE)),
    ("conf/db.properties", "db.%s = %s" % (PASSWORD_KEY, VALUE)),
    ("deploy/app.env", "DB_%s=%s" % (PASSWORD_KEY.upper(), VALUE)),
    ("scripts/deploy.sh", "export DB_%s=%s" % (PASSWORD_KEY.upper(), VALUE)),
    ("docker-compose.yml",
     "      POSTGRES_%s: %s" % (PASSWORD_KEY.upper(), VALUE)),
    ("config/app.yaml", "auth_%s: %s" % (TOKEN_KEY, TOKEN_VALUE)),
    ("lib/client.py", 'auth_%s = "%s"' % (TOKEN_KEY, TOKEN_VALUE)),
    ("lib/aws.py", "key_id = '%s'" % ASIA_KEY_ID),
    ("lib/aws.py", "key_id = '%s'" % A3T_KEY_ID),
    ("config/aws.ini", "aws_secret_access_key = %s" % AWS_SECRET),
    ("lib/aws.py", 'creds = {"SecretAccessKey": "%s"}' % AWS_SECRET),
    # a commit message (no file)
    (None, "rotate the db, new %s: %s" % (PASSWORD_KEY, VALUE)),
    # token shapes with no key name around them
    ("lib/x.py", "# leaked: %s" % GITHUB_PAT),
    ("lib/x.py", "# leaked: %s" % NPM_TOKEN),
]

MUST_PASS = [
    ("config/app.yaml", "%s: ${DB_%s}" % (PASSWORD_KEY, PASSWORD_KEY.upper())),
    ("src/main/resources/application.properties",
     "spring.datasource.%s=${DB_%s:}" % (PASSWORD_KEY, PASSWORD_KEY.upper())),
    ("deploy/app.env",
     "DB_%s=$DB_SECRET_FROM_VAULT" % PASSWORD_KEY.upper()),
    ("config/app.yaml", "%s: changeme-2026" % PASSWORD_KEY),
    ("config/app.yaml", "%s: <your-%s>" % (PASSWORD_KEY, PASSWORD_KEY)),
    ("config/app.yaml", "%s: !vault |" % PASSWORD_KEY),
    ("config/app.yaml", "%s: DB_PASSWORD_VALUE" % PASSWORD_KEY),
    ("config/app.yaml", "%s: required" % PASSWORD_KEY),
    ("config/app.yaml", "%s_min_length: 12" % PASSWORD_KEY),
    ("config/app.yaml", "max_%ss: 819200" % TOKEN_KEY),
    ("config/app.yaml", "%s_file: /etc/app/secret-2026.txt" % TOKEN_KEY),
    ("config/app.yaml", "%s: /run/secrets/Db2026" % PASSWORD_KEY),
    (".github/workflows/ci.yml",
     "          %s: ${{ secrets.GITHUB_TOKEN }}" % TOKEN_KEY),
    # in program code an unquoted value is an expression
    ("lib/app.py", "%s = vault.read(Name2026)" % PASSWORD_KEY),
    ("lib/App.java", "String %s = props.get(KeyName2026);" % TOKEN_KEY),
    # a git hash next to the word aws
    ("lib/x.py", "# aws-sdk pinned at %s" % GIT_HASH),
    # documentation is not configuration
    ("README.md", "%s: %s" % (PASSWORD_KEY, VALUE)),
    # references inside quotes, now that the quoted rule knows "token"
    ("Dockerfile", 'ENV API_%s="${API_%s}"' % (TOKEN_KEY.upper(),
                                               TOKEN_KEY.upper())),
    ("supabase/config.toml",
     'auth_%s = "env(SMS_PROVIDER_AUTH_TOKEN_2026)"' % TOKEN_KEY),
    ("lib/x.py", "url = 'https://bot:${GITHUB_%s}@github.com/org/repo'"
     % TOKEN_KEY.upper()),
]


@pytest.mark.parametrize("path, line", MUST_BLOCK)
def test_a_real_secret_is_found(path, line):
    assert find(path, line) is not None, line


@pytest.mark.parametrize("path, line", MUST_PASS)
def test_a_placeholder_or_reference_is_not_a_secret(path, line):
    assert find(path, line) is None, find(path, line)


def test_the_report_never_carries_the_secret_value():
    # check_secrets reports the first 6 characters of the matched text,
    # which for these rules is the key, not the value
    for path, line in MUST_BLOCK:
        _name, matched = find(path, line)
        assert VALUE[:6] not in matched[:6]
        assert AWS_SECRET[:6] not in matched[:6]


@pytest.mark.parametrize("line", [
    "a" * 200_000,                  # a run of letters: quadratic before
    "ab://cd:" * 25_000,            # many URL starts with no credentials
    "%s: %s: " % (PASSWORD_KEY, TOKEN_KEY) * 10_000,
], ids=["letters", "url-starts", "key-words"])
def test_a_long_line_is_scanned_quickly(line):
    # the unbounded URL rule took 12.6 s on 100,000 letters; the whole line
    # is still scanned, so a secret at its end is found
    started = time.perf_counter()
    assert find("data/blob.yaml", line) is None
    assert find("data/blob.yaml", line + " " + ASIA_KEY_ID) is not None
    assert time.perf_counter() - started < 3


def test_this_file_holds_no_secret_shaped_line():
    checker = gate.Gate("/nonexistent", "main")
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        for line in f:
            assert checker.find_secret(line, "tests/x.yaml") is None, line


needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None,
                                   reason="semgrep is not installed")


@needs_semgrep
def test_unquoted_config_secrets_block_the_gate():
    def change(repo):
        write(repo, "config/app.yaml",
              "db:\n  %s: %s\n" % (PASSWORD_KEY, VALUE))
        write(repo, "src/main/resources/application.properties",
              "spring.datasource.%s=%s\n" % (PASSWORD_KEY, VALUE))
    code, rows, _run_dir = run_gate(make_repo({}, change))
    assert rows[SECRETS]["blocking"] is True, rows[SECRETS]["outcome"]
    assert "unquoted secret in configuration" in rows[SECRETS]["outcome"]
    assert VALUE not in rows[SECRETS]["outcome"]
    assert code == 1


@needs_semgrep
def test_placeholders_and_references_do_not_block_the_gate():
    def change(repo):
        write(repo, "config/app.yaml",
              "db:\n  %s: ${DB_%s}\n  api_%s: <your-%s>\n"
              % (PASSWORD_KEY, PASSWORD_KEY.upper(), TOKEN_KEY, TOKEN_KEY))
        write(repo, "src/main/resources/application.properties",
              "spring.datasource.%s=${DB_%s:}\n"
              % (PASSWORD_KEY, PASSWORD_KEY.upper()))
    code, rows, _run_dir = run_gate(make_repo({}, change))
    assert rows[SECRETS]["blocking"] is False, rows[SECRETS]["outcome"]
