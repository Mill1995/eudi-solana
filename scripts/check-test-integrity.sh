#!/usr/bin/env bash
# The honesty gate (commit-msg hook).
#
# Enforces the project's hard rule: tests are never weakened to make code pass.
# If a commit MODIFIES OR DELETES an existing test file while also changing source, the
# commit message must carry an explicit `TEST-CHANGE-JUSTIFIED: <reason>` trailer
# documenting why the test change is legitimate (a renamed symbol, a corrected assertion
# the design review approved, etc.) — never "loosened so the code passes". Newly ADDED
# tests are the normal TDD red→green pattern and do not trigger this gate.
#
# This does not prove intent; it forces a human to pause and justify, and leaves an
# auditable trail. The real guarantee comes from negative tests asserting a SPECIFIC
# error variant (see plans/PROCESS.md), which cannot be silently relaxed to "any
# failure" without showing up in review.
set -euo pipefail

msg_file="${1:-.git/COMMIT_EDITMSG}"

# Match test CODE files only — a code extension is required so manifests/docs under a
# tests/ directory (e.g. tests/gate/Cargo.toml) are NOT treated as tests.
test_re='(\.spec\.(ts|tsx|js)$|\.test\.(ts|tsx|js)$|_test\.rs$|(^|/)tests?/.*\.rs$)'
src_re='(programs/.*/src/.*\.rs$|packages/.*/src/.*\.(ts|tsx)$|apps/.*/src/.*\.(ts|tsx)$)'
# Shared test-harness files: a test-crate lib (tests/<crate>/src/*.rs) or a shared module
# (tests/**/common*.rs). One edit here can silently weaken MANY tests at once (e.g. relaxing
# a shared rejection assertion), so a change to one always demands justification — even with
# no source change, which the test+source rule below would otherwise miss.
harness_re='(^|/)tests?/.*/src/.*\.rs$|(^|/)tests?/.*/common(/.*)?\.rs$'

# Fire when an EXISTING test is modified or deleted (diff-filter MD) — that is the weakening
# risk. Newly ADDED tests alongside source are the normal TDD red→green pattern and never need
# a justification.
modified_tests="$(git diff --cached --name-only --diff-filter=MD | grep -E "$test_re" || true)"
changed_source="$(git diff --cached --name-only --diff-filter=ACMRD | grep -E "$src_re" || true)"
modified_harness="$(git diff --cached --name-only --diff-filter=MD | grep -E "$harness_re" || true)"

reason=""
if [ -n "$modified_tests" ] && [ -n "$changed_source" ]; then
  reason="modifies/deletes an existing test AND changes source"
elif [ -n "$modified_harness" ]; then
  reason="modifies/deletes a shared test-harness file (one edit can weaken many tests)"
fi

if [ -n "$reason" ]; then
  if ! grep -q '^TEST-CHANGE-JUSTIFIED:' "$msg_file"; then
    cat >&2 <<ERR
✗ Honesty gate: this commit $reason.

  Tests must never be weakened to make code pass. If this test change is
  legitimate, document it by adding a trailer to your commit message:

      TEST-CHANGE-JUSTIFIED: <why the test change is correct, not a weakening>

  If you cannot honestly justify it, STOP and open an entry in plans/ISSUES.md
  for review instead of editing the test.
ERR
    exit 1
  fi
fi
exit 0
