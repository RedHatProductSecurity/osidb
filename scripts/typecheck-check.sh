#!/usr/bin/env bash
#
# Ratchet check for mypy type errors (see AGENTS.md).
#
# Runs mypy with the same configuration as `tox -e mypy` and compares the
# set of stable "path [error-code]" signatures against the committed
# baseline in .mypy-baseline. The check fails only when a NEW signature
# appears, i.e. when a new kind of type error is introduced somewhere it
# did not occur before. Fixing errors never fails the check - shrink the
# baseline over time by running:
#
#     ./scripts/typecheck-check.sh --update
#
# The script must run in an environment where mypy and the locked
# dependencies are installed, e.g. via `tox -e typecheck` or an activated
# local venv.

set -euo pipefail

BASELINE_FILE="$(dirname "$0")/../.mypy-baseline"

UPDATE=0
if [ "${1:-}" = "--update" ]; then
    UPDATE=1
elif [ -n "${1:-}" ]; then
    echo "Usage: $0 [--update]" >&2
    exit 2
fi

TMP_CURRENT="$(mktemp)"
trap 'rm -f "$TMP_CURRENT"' EXIT

echo ">running mypy"
set +e
mypy_output="$(
    mypy --config-file .mypy.ini \
        --exclude "^.*\b(migrations)\b.*$" \
        --exclude "^.*\b(tests)\b.*$" \
        osidb/ collectors/ apps/ 2>&1
)"
mypy_status=$?
set -e

# mypy exit codes: 0 = clean, 1 = completed analysis that found type errors.
# Anything else is an invocation failure (missing binary, bad configuration,
# fatal error) and must never be treated as a passing check, nor be written
# into the baseline via --update (which would otherwise empty it).
if [ "${mypy_status}" -ne 0 ] && [ "${mypy_status}" -ne 1 ]; then
    echo "ERROR: mypy invocation failed with exit code ${mypy_status}:" >&2
    echo "${mypy_output}" >&2
    exit 1
fi

# mypy crashes must never be baselined
if grep -q "INTERNAL ERROR" <<<"${mypy_output}"; then
    echo "ERROR: mypy crashed with an internal error:" >&2
    grep -B1 -A3 "INTERNAL ERROR" <<<"${mypy_output}" >&2
    exit 1
fi

# reduce every error to a stable "path [error-code]" signature
# (no line numbers and no message text, so unrelated edits or stub updates
# do not shift existing baseline entries)
grep "error:" <<<"${mypy_output}" |
    sed -E 's/^([^:]+\.py):[0-9]+: error:.*\[([a-z-]+)\]$/\1 [\2]/' \
    > "${TMP_CURRENT}" || true

# an error line without an error code cannot be baselined - fail loudly
total_errors="$(grep -c "error:" <<<"${mypy_output}" || true)"
signatures="$(grep -cE '^[^ ]+ \[[a-z-]+\]$' "${TMP_CURRENT}" || true)"
if [ "${total_errors}" -ne "${signatures}" ]; then
    echo "ERROR: some mypy errors carry no error code and cannot be baselined:" >&2
    grep "error:" <<<"${mypy_output}" | grep -vE '\[[a-z-]+\]$' >&2 || true
    exit 1
fi

# LC_ALL=C forces byte-order sorting so that the baseline is stable
# across host and container locales
LC_ALL=C sort -u "${TMP_CURRENT}" -o "${TMP_CURRENT}"

if [ "${UPDATE}" -eq 1 ]; then
    cp "${TMP_CURRENT}" "${BASELINE_FILE}"
    echo ">baseline updated: $(wc -l < "${BASELINE_FILE}") signatures"
    exit 0
fi

if [ ! -f "${BASELINE_FILE}" ]; then
    echo "ERROR: ${BASELINE_FILE} not found - create it first:" >&2
    echo "    ./scripts/typecheck-check.sh --update" >&2
    exit 1
fi

new_signatures="$(LC_ALL=C comm -23 "${TMP_CURRENT}" "${BASELINE_FILE}")"
if [ -n "${new_signatures}" ]; then
    echo "ERROR: new type error signatures introduced (not in ${BASELINE_FILE}):" >&2
    echo "${new_signatures}" >&2
    echo "Fix them, or regenerate the baseline if they are acceptable:" >&2
    echo "    ./scripts/typecheck-check.sh --update" >&2
    exit 1
fi

stale="$(LC_ALL=C comm -13 "${TMP_CURRENT}" "${BASELINE_FILE}" | wc -l)"
echo ">typecheck ratchet passed ($(wc -l < "${TMP_CURRENT}") signatures)"
if [ "${stale}" -gt 0 ]; then
    echo ">note: ${stale} baseline signatures no longer occur - consider shrinking"
    echo ">      the baseline with: ./scripts/typecheck-check.sh --update"
fi
