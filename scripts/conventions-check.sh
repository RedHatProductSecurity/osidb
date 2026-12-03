#!/usr/bin/env bash
#
# Ratchet check for repository conventions (see AGENTS.md):
#
#  * no new usages of the deprecated osidb.helpers.get_env helpers -
#    new environment variables must be defined using pydantic_settings
#  * new data migrations must decorate their functions with @bypass_rls
#    instead of calling set_user_acls(settings.ALL_GROUPS) manually
#
# Only lines ADDED relative to BASE_REF are checked, so pre-existing legacy
# call sites never fail the check - the goal is to prevent new ones while
# the legacy ones are migrated gradually.
#
# Usage:
#   ./scripts/conventions-check.sh [base_ref]
#
# The base ref can also be set via the BASE_REF environment variable and
# defaults to origin/master. In CI, check out the repository with
# fetch-depth: 0 so that the base ref is available.

set -euo pipefail

BASE_REF="${1:-${BASE_REF:-origin/master}}"

if ! git rev-parse --verify --quiet "${BASE_REF}" >/dev/null 2>&1; then
    echo "ERROR: base ref '${BASE_REF}' not found." >&2
    echo "       Fetch it first, e.g.: git fetch origin master" >&2
    exit 1
fi

BASE="$(git merge-base "${BASE_REF}" HEAD)"
echo ">checking conventions against ${BASE_REF} (merge base $(git rev-parse --short "${BASE}"))"

status=0

# --- no new usages of the deprecated get_env helpers -----------------------
# matches direct/aliased calls and newly added imports naming the helpers
# (an aliased import such as "from osidb.helpers import get_env as legacy_env"
# is caught on its import line, since the alias call site cannot be matched
# by a line-based grep)
violations="$(
    git diff -U0 "${BASE}" -- '*.py' ':(exclude)osidb/helpers.py' |
        grep '^+' | grep -v '^+++' |
        grep -E '\bget_env(_groups|_date)?\(|from osidb\.helpers import.*\bget_env' || true
)"
if [ -n "${violations}" ]; then
    echo "ERROR: new usages of the deprecated osidb.helpers.get_env helper(s) found:"
    echo "${violations}"
    echo "       New environment variables must be defined using pydantic_settings"
    echo "       (see the Environment Variables section of AGENTS.md)."
    status=1
fi

# --- data migrations must use @bypass_rls ----------------------------------
# consecutive added lines are joined per hunk so that multi-line calls such as
#   set_user_acls(
#       settings.ALL_GROUPS,
#   )
# are detected as well as the single-line form
violations="$(
    git diff -U0 "${BASE}" -- '*migrations/*.py' |
        awk '
            /^\+\+\+/ { next }                                  # diff file header
            /^\+/     { buffer = buffer substr($0, 2) " "; next }
            { if (buffer != "") { print buffer; buffer = "" } } # hunk boundary
            END       { if (buffer != "") print buffer }
        ' |
        grep -E 'set_user_acls\([[:space:]]*settings\.ALL_GROUPS' || true
)"
if [ -n "${violations}" ]; then
    echo "ERROR: manual set_user_acls(settings.ALL_GROUPS) found in new migration code:"
    echo "${violations}"
    echo "       Decorate the forwards and backwards migration functions with"
    echo "       @bypass_rls from osidb.helpers instead (see AGENTS.md)."
    status=1
fi

# --- no tests inside migration modules --------------------------------------
# not diff-based: no test file should ever live in a migrations module
violations="$(git ls-files '*migrations/test*.py')"
if [ -n "${violations}" ]; then
    echo "ERROR: test files found inside migrations directories:"
    echo "${violations}"
    echo "       Migrations are verified by scripts/migrations-check.sh, not by"
    echo "       the test suite (see the Testing section of AGENTS.md)."
    status=1
fi

if [ "${status}" -eq 0 ]; then
    echo ">conventions check passed"
fi
exit "${status}"
