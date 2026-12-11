"""Test doubles for the lib_newtopia version-comparison surface.

``lib_newtopia`` is an internal package that public CI and the default
testrunner image cannot install, so the ACE tests must run without it.
The doubles in this module replace the comparison entry points imported
by ``apps.ace.tasks``:

* :class:`StubOsvStatus` mirrors the ``OsvStatus`` enum shape.
* :class:`ScriptedVersionRangeEvaluator` records what ACE hands to
  ``VersionRangeEvaluator`` — the range expression, the component names,
  the ecosystem and every evaluated result row — and answers with the
  verdict a test scripted for the row's purl. Verdicts can be scripted per
  range expression so tests can give different answers to the full range
  and to the upper-bound-only expression ACE builds for direct RPM build
  matches (OSIDB-5953); the outcome also carries the candidates scripted
  via ``set_candidates``, whose ``source`` provenance decides whether the
  RPM upper-bound policy applies to a row.
* :func:`scripted_result_version_candidates` and
  :func:`scripted_extract_upstream_version` feed the sibling ``versions``
  list membership path with explicit values.

Every double fails loudly when a test forgets to script a value, so a
test can never pass silently while ranging versions it did not decide.
The failure signal deliberately cannot be swallowed by the production
error handling: several paths in ``apps.ace.tasks`` catch ``Exception``
around version comparison so that a bad range degrades to a skipped hit
with a manual-triage label instead of a crashed sync, and a plain
``AssertionError`` raised here would be silently converted into exactly
that, letting the test pass (see :func:`_fail_test`).
The doubles intentionally do not re-implement the engine: the real
semantics — and the correspondence between these doubles and the library
surface they replace (enum members, callable signatures) — are verified
by ``test_version_engine.py``, which runs only where lib_newtopia is
installed (see "Testing ACE with lib-newtopia" in
``docs/developer/DEVELOP.md``).
"""

import enum
from types import SimpleNamespace
from typing import Any, NoReturn

import pytest


def _candidate_from_spec(spec: tuple) -> SimpleNamespace:
    """Build one candidate from a ``(version, ecosystem[, source])`` spec.

    ``source`` is the candidate's provenance as lib-newtopia's
    ``VersionCandidate`` reports it: ``"purl"`` (a versioned package PURL
    that names the queried component), ``"build_nvr"`` (the build itself is
    the component) or ``"dependency"`` (an embedded copy). A two-element
    spec has unknown provenance, which never triggers the RPM upper-bound
    policy (OSIDB-5953): tests that exercise it must write the source.
    """
    version, ecosystem = spec[0], spec[1]
    source = spec[2] if len(spec) > 2 else ""
    return SimpleNamespace(version=version, ecosystem=ecosystem, source=source, name="")


def _fail_test(message: str) -> NoReturn:
    """Fail the test with a signal production code cannot swallow.

    The ranging and catalog-save paths in ``apps.ace.tasks`` catch
    ``Exception`` around version comparison (``_sync_downstream_affects``
    and ``_sync_downstream_catalog``), so a plain ``AssertionError`` from
    a double would be caught there and degraded to a skipped hit with a
    manual-triage label — the test would still pass. ``pytest.fail``
    raises ``Failed``, which derives from ``BaseException`` and therefore
    reaches pytest through those handlers.
    """
    pytest.fail(message)


class StubOsvStatus(str, enum.Enum):
    """Contract-faithful stand-in for lib_newtopia's OsvStatus."""

    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"
    NO_MATCH = "no_match"  # no upstream_purls entry matched the component
    NO_RANGE = "no_range"  # matched entry has no meaningful range expression
    NO_VERSION = "no_version"  # result purl carries no version to compare


class StubDownstreamCatalogQueryError(Exception):
    """Stand-in for lib_newtopia's DownstreamCatalogQueryError sentinel."""


def unpatched_querier(*_args: Any, **_kwargs: Any) -> NoReturn:
    """Loud failure for tests that run the task without a querier double."""
    _fail_test(
        "apps.ace.tasks.NewtopiaQuerier is not patched: monkeypatch it before "
        "running the task (see the mock_querier fixture)"
    )


class ScriptedVersionRangeEvaluator:
    """Stand-in for lib_newtopia's ``VersionRangeEvaluator``.

    Records the range expression, component names and ecosystem ACE hands
    over plus every result row evaluated, and returns the verdict scripted
    for each row's purl via :meth:`VersionRangeScript.set_verdict`.
    Evaluating a row without a scripted verdict fails the test.
    """

    def __init__(
        self,
        range_expr: str,
        *,
        component: str | list[str] = "",
        ecosystems: str = "",
    ) -> None:
        self.range_expr = range_expr
        self.component = component
        self.ecosystems = ecosystems
        self.evaluated: list[Any] = []
        script.evaluators.append(self)

    def evaluate(self, result: Any) -> SimpleNamespace:
        """Answer with the scripted verdict for this result row's purl.

        A verdict scripted without ``range_expr`` answers every expression,
        including the upper-bound-only expression (``"< {fix}"``) ACE builds
        for direct RPM build matches (OSIDB-5953); a verdict scripted with
        one answers only that exact expression.

        The outcome also carries the candidates scripted via
        :meth:`VersionRangeScript.set_candidates`, or an empty list when
        none are scripted — the RPM upper-bound policy is only exercised by
        tests that script candidate provenance explicitly.
        """
        self.evaluated.append(result)
        purl = (getattr(result, "purls", None) or [None])[0]
        try:
            status, version = script.verdicts[(purl, self.range_expr)]
        except KeyError:
            try:
                status, version = script.verdicts[(purl, None)]
            except KeyError:
                _fail_test(
                    f"no scripted version-range verdict for result purl {purl!r} "
                    f"against range {self.range_expr!r}: script one with "
                    "ace_enabled.set_verdict(...) or patch "
                    "apps.ace.tasks._osv_version_status"
                )
        candidates = [
            _candidate_from_spec(spec) for spec in script.candidates.get(purl, [])
        ]
        return SimpleNamespace(status=status, version=version, candidates=candidates)


def scripted_result_version_candidates(
    result: Any, component: str | list[str] = "", ecosystems: str = ""
) -> list[SimpleNamespace]:
    """Stand-in for lib_newtopia's ``result_version_candidates``.

    Returns the candidates scripted for the row's purl via
    :meth:`VersionRangeScript.set_candidates`. Requesting candidates for a
    row without a scripted list fails the test.
    """
    purl = (getattr(result, "purls", None) or [None])[0]
    script.candidate_calls.append((purl, component))
    try:
        specs = script.candidates[purl]
    except KeyError:
        _fail_test(
            f"no scripted version candidates for result purl {purl!r}: "
            "script them with ace_enabled.set_candidates(...)"
        )
    return [_candidate_from_spec(spec) for spec in specs]


def scripted_extract_upstream_version(
    version_str: str | None, ecosystem: str = ""
) -> str | None:
    """Stand-in for lib_newtopia's ``extract_upstream_version``.

    Unscripted versions are returned unchanged. Script an explicit mapping
    with :meth:`VersionRangeScript.set_extraction` when a test relies on a
    normalization the real engine performs (RPM epoch/release stripping,
    npm ``v`` prefixes, ...); the normalization itself is covered by
    ``test_version_engine.py``.
    """
    return script.extractions.get((version_str, ecosystem), version_str)


class VersionRangeScript:
    """Per-test state shared by the doubles in this module.

    The ``ace_enabled`` fixture swaps a fresh instance into this module
    (restoring the previous one afterwards), so no state leaks between
    tests. The doubles are only ever installed by that fixture, so the
    module-level default below never accumulates state.
    """

    def __init__(self) -> None:
        self.evaluators: list[ScriptedVersionRangeEvaluator] = []
        self.verdicts: dict[
            tuple[str | None, str | None], tuple[StubOsvStatus, str | None]
        ] = {}
        self.candidate_calls: list[tuple[str | None, str | list[str]]] = []
        self.candidates: dict[str, list[tuple]] = {}
        self.extractions: dict[tuple[str, str], str] = {}

    def set_verdict(
        self,
        purl: str,
        status: StubOsvStatus,
        version: str | None = None,
        *,
        range_expr: str | None = None,
    ) -> None:
        """Script the range-evaluation verdict of the result row with ``purl``.

        Without ``range_expr`` the verdict answers every evaluation of the
        row. With ``range_expr`` it answers only that exact expression —
        used to script different answers for the full range and for the
        upper-bound-only expression ACE builds for direct RPM build matches
        (OSIDB-5953), e.g. ``range_expr="< 8.22.0"``.
        """
        self.verdicts[(purl, range_expr)] = (status, version)

    def set_candidates(
        self, purl: str, candidates: list[tuple[str, str] | tuple[str, str, str]]
    ) -> None:
        """Script the ``(version, ecosystem[, source])`` candidates of the row.

        ``source`` is the candidate's provenance — one of ``"purl"``,
        ``"dependency"`` or ``"build_nvr"`` — and decides whether the row is
        the queried component's own build (RPM upper-bound policy) or an
        embedded copy (full-range semantics). A two-element spec carries
        unknown provenance, which never triggers the policy.
        """
        self.candidates[purl] = list(candidates)

    def set_extraction(self, version: str, ecosystem: str, upstream: str) -> None:
        """Script one ``extract_upstream_version`` normalization."""
        self.extractions[(version, ecosystem)] = upstream


# Module-level binding swapped in (and restored) by the ace_enabled fixture.
script = VersionRangeScript()
