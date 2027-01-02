"""Tests for apps.ace.tasks.

lib_newtopia is an internal, optional dependency that is not installable in
public CI, so tests that exercise the task flow use the ``ace_enabled``
fixture. It patches ``HAS_LIB_NEWTOPIA=True`` and replaces the version
comparison engine with the scripted doubles from
``apps.ace.tests.version_stubs``; ``NewtopiaQuerier`` is monkeypatched
directly so the real network-calling library is never invoked. Tests that
range versions script the verdict for each result purl on the fixture's
return value (``ace_enabled.set_verdict`` / ``set_candidates``), so a test
can never pass while comparing versions it did not decide. The real engine
is exercised by ``test_version_engine.py`` where lib_newtopia is installed.
Tests of purely local logic (pre-filters, component resolution, ecosystem
extraction) run everywhere.
"""

import json
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from packageurl import PackageURL

from apps.ace.constants import (
    LABEL_AUTO_AFFECTS,
    LABEL_AUTO_REJECTED,
    LABEL_MANUAL_TRIAGE,
    LABEL_POTENTIAL_REJECTION,
    LABEL_REVIEW_NEEDED,
)
from apps.ace.osv_ranges import match_component_to_upstream
from apps.ace.tasks import (
    PreFilterAction,
    SpecialWorkflow,
    _aegis_ecosystems,
    _catalog_hit_range_outcome,
    _is_go_stdlib_component,
    _osv_version_status,
    _package_info_for_component,
    _pre_filter_component,
    _resolve_component,
    sync_flaw_affects_from_newcli,
)
from apps.ace.tests.version_stubs import StubOsvStatus
from osidb.models import Flaw, Impact
from osidb.models.affect import Affect, NotAffectedJustification
from osidb.models.flaw.label import WorkflowLabel
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    UpstreamDataFactory,
)

pytestmark = pytest.mark.unit


def test_sync_creates_one_affect_per_result(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    expected_purls = {
        PackageURL.from_string(r.purls[0]).to_string() for r in urllib3_results
    }

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    n = len(urllib3_results)
    assert stats == {
        "created": n,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    assert flaw.affects.count() == n
    assert {
        str(a.purl) for a in flaw.affects.filter(ps_update_stream="hummingbird-1")
    } == expected_purls


def test_sync_runs_query_per_flaw_component(
    monkeypatch, ace_enabled, urllib3_results, openssl_results
):
    """
    Each flaw component gets its own NewtopiaQuerier.search() call; results are
    merged. The openssl results share one PURL with urllib3 results, so that
    entry is skipped as already existing.
    """
    flaw = FlawFactory(
        components=["urllib3", "openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )
    querier_calls = []

    def _search(terms, **kwargs):
        component = terms[0]
        querier_calls.append(component)
        mapping = {"urllib3": urllib3_results, "openssl": openssl_results}
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = mapping.get(component, [])
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert querier_calls == ["urllib3", "openssl"]
    n_urllib3 = len(urllib3_results)
    assert stats == {
        "created": n_urllib3,
        "skipped": 0,
        "skipped_existing": 1,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    assert flaw.affects.count() == n_urllib3


def test_sync_skips_existing_on_second_run(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    n = len(urllib3_results)

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    first = sync_flaw_affects_from_newcli(str(flaw.uuid))
    second = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert first == {
        "created": n,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    assert second == {
        "created": 0,
        "skipped": 0,
        "skipped_existing": n,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }


def test_sync_no_components_raises(monkeypatch, ace_enabled):
    """Empty Flaw.components with no catalog is an error — nothing to search."""
    flaw = FlawFactory(components=[], workflow_name="DEFAULT", workflow_state="TRIAGE")

    with pytest.raises(ValueError, match="no non-empty components"):
        sync_flaw_affects_from_newcli(str(flaw.uuid))


def test_sync_empty_catalog_and_no_components_raises(monkeypatch, ace_enabled):
    """Empty _downstream catalog with no Flaw.components is an error."""
    monkeypatch.setenv(
        "OSIDB_AFFECTS_DOWNSTREAM_CATALOG_ENABLED_IMPACTS", '["IMPORTANT"]'
    )
    flaw = FlawFactory(
        components=[],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta={"_downstream": [{"type": "AI-Bot", "value": []}]},
    )

    with pytest.raises(ValueError, match="no non-empty components"):
        sync_flaw_affects_from_newcli(str(flaw.uuid))


def test_sync_includes_builds_as_affects(
    monkeypatch, ace_enabled, ostree_results, mock_querier
):
    """Both build and dep entries from ostree result in affects."""
    flaw = FlawFactory(
        components=["ostree"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"ostree": ostree_results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats == {
        "created": 2,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    assert flaw.affects.count() == 2

    expected = {PackageURL.from_string(r.purls[0]).to_string() for r in ostree_results}
    assert {
        str(a.purl) for a in flaw.affects.filter(ps_update_stream="hummingbird-1")
    } == expected


def test_sync_multi_stream_with_duplicate(
    monkeypatch, ace_enabled, openssl_multi_results, mock_querier
):
    """
    Multiple entries across different streams, including a same-stream duplicate
    (rhel-9.8.z / openssl appears twice — same ps_update_stream and ps_component
    so the second is skipped_existing).

    Layout (6 entries):
    - hummingbird-1 / openssl       → created
    - rhel-9.8.z   / openssl 3.5.1 → created  (first encounter)
    - rhel-9.8.z   / openssl 3.5.5 → skipped_existing (same stream+component)
    - rhel-8.8.0.z / openssl 1.1.1k→ created
    - hummingbird-1 / bootc         → created
    - hummingbird-1 / chunkah       → created
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"openssl": openssl_multi_results}),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats == {
        "created": 5,
        "skipped": 0,
        "skipped_existing": 1,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    assert flaw.affects.count() == 5

    stored_by_stream = defaultdict(set)
    for a in flaw.affects.all():
        stored_by_stream[a.ps_update_stream].add(
            PackageURL.from_string(str(a.purl)).name
        )

    assert stored_by_stream["hummingbird-1"] == {"openssl", "bootc", "chunkah"}
    assert stored_by_stream["rhel-9.8.z"] == {"openssl"}
    assert stored_by_stream["rhel-8.8.0.z"] == {"openssl"}

    # Second run: all 6 entries find existing affects; duplicate also matches → 6 skipped
    stats2 = sync_flaw_affects_from_newcli(str(flaw.uuid))
    assert stats2 == {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 6,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    assert flaw.affects.count() == 5


def test_sync_no_op_when_lib_newtopia_missing(monkeypatch):
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    monkeypatch.setattr("apps.ace.tasks.HAS_LIB_NEWTOPIA", False)
    result = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert result == {"skipped_reason": "lib_newtopia not installed"}
    assert flaw.affects.count() == 0


def test_sync_sets_created_by_and_updated_by(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """ACE-created affects must have created_by and updated_by set to AffectCreationEngine."""
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    for affect in flaw.affects.all():
        assert affect.created_by == "AffectCreationEngine"
        assert affect.updated_by == "AffectCreationEngine"


def test_sync_sets_assist_meta(monkeypatch, ace_enabled, urllib3_results, mock_querier):
    """ACE-created affects must have assist_meta populated with expected keys."""
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    for affect in flaw.affects.all():
        meta = affect.assist_meta
        assert "osv_status" in meta
        assert "osv_version_checked" in meta
        assert "osv_range_used" in meta
        # moved to flaw level
        assert "tool_input" not in meta
        assert "tool_trigger" not in meta


def test_sync_sets_flaw_assist_meta(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """The query, all results and the trigger are logged on the flaw."""
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )
    sync_flaw_affects_from_newcli(str(flaw.uuid), trigger="test trigger")
    flaw.refresh_from_db()
    ace_meta = flaw.assist_meta["ace"]
    assert ace_meta["trigger"] == "test trigger"
    assert "tool_name" in ace_meta
    assert len(ace_meta["queries"]) == 1
    query = ace_meta["queries"][0]
    assert "urllib3" in query["tool_input"]
    assert len(query["results"]) == len(urllib3_results)


def test_sync_respects_ps_modules_setting(monkeypatch, ace_enabled, urllib3_results):
    monkeypatch.setenv(
        "OSIDB_AFFECTS_AUTO_CREATE_PS_MODULES",
        '["hummingbird-1","rhel-9"]',
    )
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    seen_filter_products = []

    def _search(terms, **kwargs):
        qs = MagicMock()

        def _filter(**fkwargs):
            seen_filter_products.append(fkwargs.get("products"))
            inner = MagicMock()
            inner.all.return_value = urllib3_results
            return inner

        qs.filter.side_effect = _filter
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert seen_filter_products == [["hummingbird-1", "rhel-9"]]


# ── Version-range / OSV upstream_purls integration tests ─────────────────────


def test_sync_marks_notaffected_when_version_outside_range(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_openssl_rpm
):
    """
    A NOT_AFFECTED verdict for a result row must create a NOTAFFECTED affect
    and count it in marked_notaffected (the out-of-range decision itself is
    the engine's, covered by test_version_engine.py).
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src"),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.5.1",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED


def test_sync_creates_affected_when_version_in_range(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_openssl_rpm
):
    """
    An AFFECTED verdict for a result row must create an affect that
    auto_resolve applies to (the in-range decision itself is the engine's,
    covered by test_version_engine.py).
    """
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src"),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED


# ── RPM upper-bound policy (OSIDB-5953) ───────────────────────────────────────


def _script_own_rpm_row(
    script,
    purl,
    *,
    raw_version,
    upstream_version,
    full_range_status,
    upper_bound_status,
):
    """Script one direct RPM build row evaluated against a range.

    ``full_range_status`` answers the whole upstream range; the RPM
    upper-bound policy re-compares the same row against ``"< fix>"`` only,
    which ``upper_bound_status`` answers. The candidate testifies that the
    row's comparable version is the component's own RPM build.
    """
    script.set_verdict(purl, full_range_status, upstream_version)
    script.set_verdict(
        purl, upper_bound_status, upstream_version, range_expr="< 8.22.0"
    )
    script.set_candidates(purl, [(raw_version, "rpm", "purl")])
    script.set_extraction(raw_version, "rpm", upstream_version)


def test_sync_rpm_build_below_introduction_is_affected(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_curl_linux
):
    """An RPM build whose base version is below the upstream
    introduced bound must not be NOTAFFECTED — backports can add the
    vulnerable code without changing the base version (CVE-2026-86409).
    Only the version where the CVE was fixed may rule the RPM out.
    """
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)

    purl = "pkg:rpm/redhat/curl@7.61.1-14.el9_2?arch=src"
    # The full-range comparison clears the build on the untrusted lower
    # bound; the upper-bound-only comparison must not.
    _script_own_rpm_row(
        ace_enabled,
        purl,
        raw_version="7.61.1-14.el9_2",
        upstream_version="7.61.1",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.AFFECTED,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result("rhel-9.8.z", purl)]}),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == "affected"
    assert affect.assist_meta["osv_version_checked"] == "7.61.1"
    assert affect.assist_meta["osv_range_used"] == ">= 7.75.0, < 8.22.0"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


def test_sync_rpm_build_at_or_above_fix_is_not_affected(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_curl_linux
):
    """At or above the fix boundary the vulnerable code is gone: NOTAFFECTED
    keeps its justification."""
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)

    purl = "pkg:rpm/redhat/curl@8.22.0-1.el9?arch=src"
    _script_own_rpm_row(
        ace_enabled,
        purl,
        raw_version="8.22.0-1.el9",
        upstream_version="8.22.0",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.NOT_AFFECTED,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result("rhel-9.8.z", purl)]}),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert (
        affect.not_affected_justification
        == NotAffectedJustification.VULN_CODE_NOT_PRESENT
    )
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


def test_sync_rpm_build_in_range_stays_affected(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_curl_linux
):
    """A version inside the range is below the fix too: stays affected."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)

    purl = "pkg:rpm/redhat/curl@8.0.1-1.el9?arch=src"
    _script_own_rpm_row(
        ace_enabled,
        purl,
        raw_version="8.0.1-1.el9",
        upstream_version="8.0.1",
        full_range_status=StubOsvStatus.AFFECTED,
        upper_bound_status=StubOsvStatus.AFFECTED,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result("rhel-9.8.z", purl)]}),
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


@pytest.mark.parametrize("row_version", ["7.61.1", "9.5.0"])
def test_sync_rpm_build_introduced_only(
    monkeypatch,
    ace_enabled,
    mock_querier,
    result,
    upstream_purls_curl_linux_open_ended,
    row_version,
):
    """With no fixed version anywhere the evidence has no boundary the RPM
    policy trusts: an out-of-range (below-introduction) verdict is
    inconclusive, but an in-range verdict still confirms affectedness."""
    if row_version == "9.5.0":
        PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux_open_ended)

    purl = f"pkg:rpm/redhat/curl@{row_version}-1.el9?arch=src"
    # The row is the component's own RPM build; the open-ended range
    # ">= 7.75.0" clears 7.61.1 (the untrusted lower bound) and confirms
    # 9.5.0 as in range.
    ace_enabled.set_candidates(purl, [(f"{row_version}-1.el9", "rpm", "purl")])
    ace_enabled.set_extraction(f"{row_version}-1.el9", "rpm", row_version)
    ace_enabled.set_verdict(
        purl,
        StubOsvStatus.AFFECTED
        if row_version == "9.5.0"
        else StubOsvStatus.NOT_AFFECTED,
        row_version,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result("rhel-9.8.z", purl)]}),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.assist_meta["rpm_upper_bound_skipped"] == "no_fix_boundary"
    if row_version == "7.61.1":
        assert stats["marked_notaffected"] == 0
        assert affect.affectedness == Affect.AffectAffectedness.NEW
        assert affect.resolution == Affect.AffectResolution.NOVALUE
        assert not affect.not_affected_justification
        assert affect.assist_meta["osv_status"] == "unknown"
        assert affect.assist_meta["osv_version_checked"] is None
        assert WorkflowLabel.objects.filter(
            flaw=flaw, name=LABEL_MANUAL_TRIAGE
        ).exists()
    else:
        # The introduced bound can confirm affectedness; it just can never
        # rule a build out.
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.assist_meta["osv_status"] == "affected"
        assert affect.assist_meta["osv_version_checked"] == "9.5.0"
        assert not WorkflowLabel.objects.filter(
            flaw=flaw, name=LABEL_MANUAL_TRIAGE
        ).exists()


@pytest.mark.parametrize(
    ("row_version", "expected_affectedness", "expected_meta"),
    [
        # Below every known fix: no fix can be in the build's lineage.
        (
            "7.61.1",
            Affect.AffectAffectedness.AFFECTED,
            {"rpm_fix_bounds": ["7.88.0", "8.22.0"]},
        ),
        # Between the fix boundaries of disjoint release branches: which
        # bound applies is not established.
        (
            "8.0.1",
            Affect.AffectAffectedness.NEW,
            {"rpm_upper_bound_skipped": "ambiguous_fix_boundary"},
        ),
        # At or above every known fix: conclusively fixed.
        (
            "8.23.0",
            Affect.AffectAffectedness.NOTAFFECTED,
            {"rpm_fix_bounds": ["7.88.0", "8.22.0"]},
        ),
    ],
)
def test_sync_rpm_build_disjoint_fixes_regions(
    monkeypatch,
    ace_enabled,
    mock_querier,
    result,
    upstream_purls_curl_linux_disjoint,
    row_version,
    expected_affectedness,
    expected_meta,
):
    """Disjoint release-branch fixes decide per region: below
    every fix the build resolves as affected, at or above every fix it is
    NOTAFFECTED, and the gap between fixes stays inconclusive."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux_disjoint)

    purl = f"pkg:rpm/redhat/curl@{row_version}-1.el9?arch=src"
    raw_version = f"{row_version}-1.el9"
    ace_enabled.set_candidates(purl, [(raw_version, "rpm", "purl")])
    ace_enabled.set_extraction(raw_version, "rpm", row_version)
    # The full ranges clear all three versions (7.61.1 below the first
    # introduction, 8.0.1 and 8.23.0 outside both branch intervals) — the
    # fix-boundary comparisons decide instead.
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, row_version)
    ace_enabled.set_verdict(
        purl,
        StubOsvStatus.AFFECTED
        if row_version == "7.61.1"
        else StubOsvStatus.NOT_AFFECTED,
        row_version,
        range_expr="< 7.88.0, < 8.22.0",
    )
    ace_enabled.set_verdict(
        purl,
        StubOsvStatus.AFFECTED
        if row_version in ("7.61.1", "8.0.1")
        else StubOsvStatus.NOT_AFFECTED,
        row_version,
        range_expr="< 7.88.0 || < 8.22.0",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result("rhel-9.8.z", purl)]}),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == expected_affectedness
    for key, value in expected_meta.items():
        assert affect.assist_meta[key] == value
    if expected_affectedness == Affect.AffectAffectedness.NOTAFFECTED:
        assert stats["marked_notaffected"] == 1
        assert (
            affect.not_affected_justification
            == NotAffectedJustification.VULN_CODE_NOT_PRESENT
        )
    elif expected_affectedness == Affect.AffectAffectedness.NEW:
        assert stats["marked_notaffected"] == 0
        assert affect.resolution == Affect.AffectResolution.NOVALUE
        assert not affect.not_affected_justification
        assert affect.assist_meta["osv_status"] == "unknown"
        assert affect.assist_meta["osv_version_checked"] is None
        assert WorkflowLabel.objects.filter(
            flaw=flaw, name=LABEL_MANUAL_TRIAGE
        ).exists()


def test_sync_embedded_rpm_copy_below_introduction_is_affected(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_curl_linux
):
    """An embedded RPM copy of the component — e.g. inside an RHCOS node
    build — is an RPM version like the component's own build: it is ranged
    by the fix boundary, never cleared by the introduced bound."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)

    purl = "pkg:oci/parent-container?repository_url=registry.redhat.io/parent"
    # The full range clears the copy (below the introduced bound); the
    # fix-boundary comparison must not.
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, "7.61.1")
    ace_enabled.set_verdict(
        purl, StubOsvStatus.AFFECTED, "7.61.1", range_expr="< 8.22.0"
    )
    ace_enabled.set_candidates(purl, [("7.61.1-14.el8.x86_64", "rpm", "dependency")])
    ace_enabled.set_extraction("7.61.1-14.el8.x86_64", "rpm", "7.61.1")
    row = result(
        "rhel-9.8.z",
        purl,
        sources=[
            SimpleNamespace(
                dependencies=[
                    SimpleNamespace(
                        version="7.61.1-14.el8.x86_64", name="curl", ecosystem="rpm"
                    )
                ]
            )
        ],
    )
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_querier({"curl": [row]}))

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_version_checked"] == "7.61.1"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


def test_sync_embedded_npm_copy_keeps_full_range_verdict(
    monkeypatch, ace_enabled, mock_querier, result
):
    """A copy of the component in another packaging ecosystem — e.g. an npm
    package embedded in an RPM build — is ranged by its own version with
    the full range; the RPM upper-bound policy never applies to it."""
    flaw = FlawFactory(
        components=["leftpad"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/leftpad",
                "name": "leftpad",
                "ecosystem": "npm",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.5.0"}, {"fixed": "2.0.0"}],
                    }
                ],
                "versions": [],
            }
        ],
    )

    purl = "pkg:oci/parent-container?repository_url=registry.redhat.io/parent"
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, "1.0.0")
    ace_enabled.set_candidates(purl, [("1.0.0", "npm", "dependency")])
    row = result(
        "rhel-9.8.z",
        purl,
        sources=[
            SimpleNamespace(
                dependencies=[
                    SimpleNamespace(version="1.0.0", name="leftpad", ecosystem="npm")
                ]
            )
        ],
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"leftpad": [row]})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert "rpm_upper_bound" not in affect.assist_meta
    assert "rpm_upper_bound_skipped" not in affect.assist_meta


def test_sync_non_rpm_build_keeps_full_range_verdict(
    monkeypatch, ace_enabled, mock_querier, result
):
    """The upper-bound policy is RPM-specific: an own-build match in another
    packaging ecosystem keeps full-range semantics."""
    flaw = FlawFactory(
        components=["leftpad"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/leftpad",
                "name": "leftpad",
                "ecosystem": "npm",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.5.0"}, {"fixed": "2.0.0"}],
                    }
                ],
                "versions": [],
            }
        ],
    )

    purl = "pkg:npm/leftpad@1.0.0"
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, "1.0.0")
    ace_enabled.set_candidates(purl, [("1.0.0", "npm", "purl")])
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"leftpad": [result("rhel-9.8.z", purl)]}),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert "rpm_upper_bound" not in affect.assist_meta


def test_sync_no_upstream_match_requires_manual_triage(
    monkeypatch, ace_enabled, mock_querier, result
):
    """
    No upstream_purls entry matches the component name.
    The affect must be NEW and manually triaged.
    """
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:rpm/redhat/openssl",
                "name": "openssl",
                "ecosystem": "Linux",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "3.0.9"}],
                    }
                ],
                "versions": [],
            }
        ],
    )

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/curl@7.76.1-19.el9?arch=src"),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"curl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == "no_match"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_no_range_requires_manual_triage(
    monkeypatch, ace_enabled, mock_querier, result
):
    """
    upstream_purls entry matches the component but has empty ranges.
    The affect must be NEW and manually triaged.
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:rpm/redhat/openssl",
                "name": "openssl",
                "ecosystem": "Linux",
                "ranges": [],
                "versions": [],
            }
        ],
    )

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src"),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == "no_range"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


@pytest.mark.parametrize(
    "osv_status",
    ["no_match", "no_range", "unknown"],
)
def test_sync_unresolved_osv_status_requires_manual_triage(
    monkeypatch,
    ace_enabled,
    mock_querier,
    result,
    upstream_purls_mistune_pypi,
    osv_status,
):
    # resolve the parametrized status value through the (stub) enum
    osv_status = StubOsvStatus(osv_status)
    flaw = FlawFactory(
        components=["mistune"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_mistune_pypi)

    monkeypatch.setattr(
        "apps.ace.tasks._osv_version_status",
        lambda *args, **kwargs: (osv_status, "< 3.3.0", "3.3.3", {}),
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"mistune": [result("rhoai-3.5", "pkg:pypi/mistune@3.3.3")]}),
    )

    def auto_resolve_must_not_be_called(*args, **kwargs):
        raise AssertionError("auto_resolve must not be called")

    monkeypatch.setattr(Affect, "auto_resolve", auto_resolve_must_not_be_called)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == osv_status.value

    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_fixed_mistune_version_marks_not_affected(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_mistune_pypi
):
    flaw = FlawFactory(
        components=["mistune"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_mistune_pypi)

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"mistune": [result("rhoai-3.5", "pkg:pypi/mistune@3.3.3")]}),
    )
    ace_enabled.set_verdict(
        "pkg:pypi/mistune@3.3.3", StubOsvStatus.NOT_AFFECTED, "3.3.3"
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == "not_affected"


def test_sync_assist_meta_includes_osv_fields(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_openssl_rpm
):
    """
    Every created affect (AFFECTED or NOTAFFECTED) must have osv_* keys in assist_meta.
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src"),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.5.1",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    meta = affect.assist_meta
    assert meta["osv_range_used"] == "< 3.0.9"
    assert meta["osv_version_checked"] == "3.5.1"
    assert meta["osv_status"] == "not_affected"


def test_sync_returns_marked_notaffected_count(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_openssl_rpm
):
    """sync_flaw_affects_from_newcli return dict includes marked_notaffected."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src"),
        result("rhel-8.8.0.z", "pkg:rpm/redhat/openssl@3.5.1-7.el8?arch=src"),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.5.1",
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.5.1-7.el8?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.5.1",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats == {
        "created": 2,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 2,
        "pre_filtered": 0,
    }


_CVELIST = Path(__file__).resolve().parents[3] / "collectors/cveorg/tests/cvelistV5"
_GO_HTTP = "net/http/internal"


def _cve_record(cve_id: str) -> dict:
    """Load one CVE.org record from the cvelistV5 test corpus."""
    with (_CVELIST / f"{cve_id}.json").open() as handle:
        return json.load(handle)


def _store_cve(flaw, cve_id):
    from collectors.cveorg.affected import affected_to_upstream_purls

    UpstreamDataFactory(
        flaw=flaw,
        source="CVEORG",
        upstream_purls=affected_to_upstream_purls(_cve_record(cve_id)),
    )


def _stub_build(monkeypatch, mock_querier, result, component, stream, version):
    purl = f"pkg:rpm/redhat/demo@{version}?arch=src"
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({component: [result(stream, purl)]}),
    )


def _openssl_flaw():
    return FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )


def _query_openssl(monkeypatch, mock_querier, result, version):
    purl = f"pkg:rpm/redhat/openssl@{version}?arch=src"
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"openssl": [result("rhel-9.8.z", purl)]}),
    )


def _cveorg_entry(name, ecosystem, fixed, purl=""):
    return {
        "name": name,
        "ecosystem": ecosystem,
        "purl": purl,
        "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
        ],
        "versions": [],
    }


@pytest.mark.parametrize(
    "entries, ecosystem, expected_range",
    [
        ([("demo", "npm", "1.5.0"), ("demo", "maven", "5.0.0")], "maven", "< 5.0.0"),
        ([("demo", "npm", "1.5.0")], "maven", None),
        (
            [("demo", "generic", "1.5.0"), ("demo", "maven", "5.0.0")],
            "maven",
            "< 5.0.0",
        ),
        ([("demo", "generic", "5.0.0")], "maven", "< 5.0.0"),
        ([("demo", "generic", "1.5.0", "pkg:npm/demo")], "maven", None),
        (
            [("demo", "generic", "5.0.0", "pkg:maven/org.example/demo")],
            "maven",
            "< 5.0.0",
        ),
        ([("openssl", "generic", "3.0.9")], "", "< 3.0.9"),
        ([("demo", "npm", "1.5.0"), ("demo", "maven", "5.0.0")], "", None),
    ],
)
def test_cveorg_fallback_selects_one_ecosystem(entries, ecosystem, expected_range):
    purls = [_cveorg_entry(*entry) for entry in entries]
    info, source = _package_info_for_component(
        entries[0][0], [], ecosystem, lambda: purls
    )
    if expected_range is None:
        assert info is None
        assert source == "osv"
        return
    assert source == "cveorg"
    assert info is not None
    assert info.ecosystem == ecosystem
    assert info.affected_range() == expected_range


def test_purl_keeps_both_version_type_intervals():
    from collectors.cveorg.affected import affected_to_upstream_purls

    def affected_range(purl=""):
        product = {
            "product": "demo",
            "versions": [
                {
                    "version": "0",
                    "lessThan": "1.0",
                    "versionType": "semver",
                    "status": "affected",
                },
                {
                    "version": "2.0",
                    "lessThan": "3.0",
                    "versionType": "maven",
                    "status": "affected",
                },
            ],
        }
        if purl:
            product["packageURL"] = purl
        entries = affected_to_upstream_purls(
            {"containers": {"cna": {"affected": [product]}}}
        )
        info, _ = _package_info_for_component("demo", [], "maven", lambda: entries)
        return info.affected_range()

    assert affected_range("pkg:maven/org.example/demo") == "< 1.0 || >= 2.0, < 3.0"
    assert affected_range() == ">= 2.0, < 3.0"


def test_version_outside_range_uses_cve_default_status(ace_enabled):
    purl = "pkg:generic/demo@2.0"
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, "2.0")
    row = SimpleNamespace(purls=[purl])

    def status(cve_default_status):
        entry = _cveorg_entry("demo", "generic", "1.0")
        if cve_default_status is not None:
            entry["cve_default_status"] = cve_default_status
        info = match_component_to_upstream("demo", [entry])
        result, _range, _version, _meta = _osv_version_status(
            info, row, query_component="demo"
        )
        return result

    assert status("") is StubOsvStatus.UNKNOWN
    assert status("unaffected") is StubOsvStatus.NOT_AFFECTED
    assert status(None) is StubOsvStatus.NOT_AFFECTED

    low = _cveorg_entry("demo", "generic", "1.0")
    low["cve_default_status"] = "unaffected"
    high = _cveorg_entry("demo", "generic", "5.0")
    high["cve_default_status"] = "affected"
    merged, _source = _package_info_for_component("demo", [], "", lambda: [low, high])
    assert merged.cve_default_status.value == StubOsvStatus.UNKNOWN.value


def test_explicit_unaffected_version_is_not_covered_by_affected_default(ace_enabled):
    """CVE-2026-99754 lists Linux 2.6.38 as affected and earlier versions as unaffected.

    defaultStatus is affected. The explicit unaffected range must not make 2.6.37 affected.
    """
    from collectors.cveorg.affected import affected_to_upstream_purls

    entries = affected_to_upstream_purls(_cve_record("CVE-2026-99754"))
    info = match_component_to_upstream("Linux", entries)
    inside = "pkg:generic/linux@2.6.38"
    outside = "pkg:generic/linux@2.6.37"
    ace_enabled.set_verdict(inside, StubOsvStatus.AFFECTED, "2.6.38")
    ace_enabled.set_verdict(outside, StubOsvStatus.NOT_AFFECTED, "2.6.37")

    def status(purl):
        result, _range, _checked, _meta = _osv_version_status(
            info, SimpleNamespace(purls=[purl]), query_component="Linux"
        )
        return result

    assert status(inside) is StubOsvStatus.AFFECTED
    assert status(outside) is StubOsvStatus.UNKNOWN


@pytest.mark.parametrize(
    "version, affectedness",
    [
        ("1.23.1-1.el9", Affect.AffectAffectedness.AFFECTED),
        ("1.24.3-1.el9", Affect.AffectAffectedness.NOTAFFECTED),
    ],
)
def test_sync_uses_cveorg_range_when_osv_has_none(
    monkeypatch,
    ace_enabled,
    mock_querier,
    result,
    version,
    affectedness,
):
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=[_GO_HTTP], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    _store_cve(flaw, "CVE-2025-22871")
    _stub_build(monkeypatch, mock_querier, result, _GO_HTTP, "rhel-9.8.z", version)
    ace_enabled.set_verdict(
        f"pkg:rpm/redhat/demo@{version}?arch=src",
        (
            StubOsvStatus.AFFECTED
            if affectedness is Affect.AffectAffectedness.AFFECTED
            else StubOsvStatus.NOT_AFFECTED
        ),
        version.split("-", 1)[0],
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == affectedness
    assert affect.assist_meta["range_source"] == "cveorg"
    assert affect.assist_meta["osv_range_used"] == "< 1.23.8 || >= 1.24.0-0, < 1.24.2"


def test_sync_cveorg_without_usable_range_stays_unresolved(
    monkeypatch, ace_enabled, mock_querier, result
):
    flaw = _openssl_flaw()
    _query_openssl(monkeypatch, mock_querier, result, "3.0.7-18.el9_2")

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert not flaw.upstream_data.filter(source="CVEORG").exists()


def test_sync_uses_stored_cveorg_range_without_calling_api(
    monkeypatch, ace_enabled, mock_querier, result
):
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = _openssl_flaw()
    UpstreamDataFactory(
        flaw=flaw,
        source="CVEORG",
        upstream_purls=[_cveorg_entry("openssl", "generic", "3.0.9")],
    )
    _query_openssl(monkeypatch, mock_querier, result, "3.0.7-18.el9_2")
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["range_source"] == "cveorg"


def test_hummingbird_sync_uses_cveorg_range_for_notaffected(
    monkeypatch, ace_enabled, mock_querier, result
):
    from apps.ace.tasks import sync_hummingbird_affects

    module = PsModuleFactory(name="hummingbird-1", bts_key="HUM")
    stream = PsUpdateStreamFactory(
        name="hummingbird-1", ps_module=module, default_to_ps_module=module
    )
    flaw = FlawFactory(components=[_GO_HTTP])
    _store_cve(flaw, "CVE-2025-22871")
    _stub_build(
        monkeypatch, mock_querier, result, _GO_HTTP, stream.name, "1.24.3-1.hum1"
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/demo@1.24.3-1.hum1?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "1.24.3",
    )

    sync_hummingbird_affects(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.assist_meta["range_source"] == "cveorg"
    assert "CVE.org" in affect.affectedness_explanation


# ── NO_VERSION fallback tests ──────────────────────────────────────────────────


def test_sync_container_row_notaffected_verdict(
    monkeypatch, ace_enabled, mock_querier, upstream_purls_openssl_rpm, result
):
    """
    Container/OCI PURLs carry no package version — the real dependency version
    lives in sources[].dependencies[] and only the engine sees it.  A
    NOT_AFFECTED verdict for such a row must create a NOTAFFECTED affect
    carrying the container PURL and the checked version in assist_meta.
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    dep = SimpleNamespace(
        version="3.5.1-7.el9_7.x86_64", name="openssl", ecosystem="rpm"
    )
    src = SimpleNamespace(dependencies=[dep])
    results = [
        result(
            "hummingbird-1",
            "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
            sources=[src],
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        StubOsvStatus.NOT_AFFECTED,
        "3.5.1",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.assist_meta["osv_status"] == "not_affected"
    assert affect.assist_meta["osv_version_checked"] == "3.5.1"


def test_sync_container_row_affected_verdict(
    monkeypatch, ace_enabled, mock_querier, upstream_purls_openssl_rpm, result
):
    """
    An AFFECTED verdict for a container row must create an AFFECTED affect
    carrying the container PURL (auto_resolve applies).
    """
    PsUpdateStreamFactory(name="hummingbird-1")
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    dep = SimpleNamespace(version="3.0.7-18.el9_2", name="openssl", ecosystem="rpm")
    src = SimpleNamespace(dependencies=[dep])
    results = [
        result(
            "hummingbird-1",
            "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
            sources=[src],
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == "affected"


def test_sync_no_version_creates_new_affect(
    monkeypatch, ace_enabled, mock_querier, upstream_purls_openssl_rpm, result
):
    """
    When no version can be extracted at all (no PURL version, no dependencies,
    no build_nvr), the affect must be created as NEW — not AFFECTED/DELEGATED.
    This prevents false-positive trackers for components outside the range.
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    results = [
        result(
            "hummingbird-1",
            "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        StubOsvStatus.NO_VERSION,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == "no_version"


def test_sync_no_version_applies_manual_triage_label(
    monkeypatch, ace_enabled, mock_querier, upstream_purls_openssl_rpm, result
):
    """
    When an affect is created as NEW due to NO_VERSION, the manual-triage
    label must be applied so analysts can pick up the flaw.
    """
    from osidb.models.flaw.label import WorkflowLabel

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    results = [
        result(
            "hummingbird-1",
            "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        StubOsvStatus.NO_VERSION,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_parent_build_purl_ranges_by_bundled_component_version(
    monkeypatch, ace_enabled, mock_querier, result
):
    """
    A build-level PURL that merely bundles the queried component must be
    ranged by the component's own version from sources[].dependencies[],
    never by the parent build's PURL version (OSIDB-5947).
    """
    PsUpdateStreamFactory(name="hummingbird-1")
    flaw = FlawFactory(
        components=["widget"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/widget",
                "name": "widget",
                "ecosystem": "npm",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ],
                "versions": [],
            }
        ],
    )

    dep = SimpleNamespace(version="1.0.0", name="widget", ecosystem="npm")
    src = SimpleNamespace(dependencies=[dep])
    results = [
        result(
            "hummingbird-1",
            "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
            sources=[src],
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src", StubOsvStatus.AFFECTED, "1.0.0"
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"widget": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    # ACE hands the upstream range, the queried component names and the
    # whole row to the engine; which version of the row it then picks is
    # the engine's contract (test_version_engine.py).
    (evaluator,) = ace_enabled.evaluators
    assert evaluator.range_expr == "< 2.0.0"
    assert evaluator.component == ["widget"]
    assert evaluator.ecosystems == "npm"
    assert evaluator.evaluated == results

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == "affected"
    assert affect.assist_meta["osv_version_checked"] == "1.0.0"


def test_sync_parent_build_purl_without_component_version_is_no_version(
    monkeypatch, ace_enabled, mock_querier, result
):
    """
    A parent build that bundles the component but carries no version of it
    must yield NO_VERSION — never a range verdict computed from the parent
    build's own PURL version (OSIDB-5947).
    """
    flaw = FlawFactory(
        components=["widget"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/widget",
                "name": "widget",
                "ecosystem": "npm",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ],
                "versions": [],
            }
        ],
    )

    results = [
        result(
            "hummingbird-1",
            "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
            build_nvr="parent-9.0.0-1",
            build_name="parent",
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src", StubOsvStatus.NO_VERSION
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"widget": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.assist_meta["osv_status"] == "no_version"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_renamed_own_build_ranged_by_component_names(
    monkeypatch, ace_enabled, mock_querier, result
):
    """
    A component's own build shipped under a renamed downstream package
    (CPAN's DBI as the perl-DBI RPM) must be ranged: the realistic
    upstream purl only carries the upstream package name, so the row is
    identified by the queried component names — the flaw component and
    its resolved downstream package name (OSIDB-5947).
    """
    from collectors.component_mapping.models import (
        ComponentMapEntry,
        VerifiedMapping,
    )

    # The CVE names the CPAN module DBI; the mapping resolves it to the
    # downstream RPM package name used to query newtopia.
    ComponentMapEntry.objects.create(name="DBI", upstream_packages="perl-DBI")
    VerifiedMapping.objects.create(name="DBI", upstream_package="perl-DBI")
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["DBI"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                # realistic OSV shape: the upstream purl names the upstream
                # package (DBI), never the downstream RPM name (perl-DBI)
                "purl": "pkg:cpan/DBI",
                "name": "DBI",
                "ecosystem": "cpan",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.632"}],
                    }
                ],
                "versions": [],
            }
        ],
    )

    # the component's own downstream build, fixed after the range bound
    purl = "pkg:rpm/redhat/perl-DBI@1.643-7.el9?arch=src"
    results = [result("rhel-9.8.z", purl)]
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, "1.643")
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"perl-DBI": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    # The row is identified by the queried component names: the resolved
    # downstream package name and the flaw component, while the upstream
    # purl name (DBI) is already covered by the flaw component.
    (evaluator,) = ace_enabled.evaluators
    assert evaluator.range_expr == "< 1.632"
    assert evaluator.component == ["perl-DBI", "DBI"]
    assert evaluator.ecosystems == "cpan"
    assert evaluator.evaluated == results

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.ps_component == "perl-DBI"
    assert affect.assist_meta["osv_status"] == "not_affected"
    assert affect.assist_meta["osv_version_checked"] == "1.643"


# ── Ecosystem scoping tests ────────────────────────────────────────────────────


def test_sync_passes_ecosystem_to_newtopia(monkeypatch, ace_enabled):
    """When UpstreamData exists for a flaw, the ecosystem derived from its PURLs
    is forwarded to NewtopiaQuerier.search()."""
    flaw = FlawFactory(
        components=["redis"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/redis",
                "name": "redis",
                "ecosystem": "npm",
                "ranges": [],
                "versions": [],
            }
        ],
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == "npm"


def test_sync_no_ecosystem_when_no_upstream_data(monkeypatch, ace_enabled):
    """Without UpstreamData the ecosystem falls back to an empty string."""
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == ""


def test_sync_queries_each_ecosystem_for_component(monkeypatch, ace_enabled):
    """When a component maps to multiple ecosystems, lib-newtopia is queried
    once per ecosystem and all results are accumulated."""
    flaw = FlawFactory(
        components=["redis"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/redis",
                "name": "redis",
                "ecosystem": "npm",
                "ranges": [],
                "versions": [],
            },
            {
                "purl": "pkg:pypi/redis",
                "name": "redis",
                "ecosystem": "PyPI",
                "ranges": [],
                "versions": [],
            },
        ],
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        eco = kwargs.get("ecosystem", "")
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = [
            SimpleNamespace(
                ps_update_stream="hummingbird-1",
                purls=[
                    f"pkg:oci/redis-{eco}?repository_url=registry.redhat.io/redis-{eco}"
                ],
                build_nvr=None,
            )
        ]
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 2
    searched_ecosystems = [kw["ecosystem"] for kw in search_kwargs]
    assert "npm" in searched_ecosystems
    assert "pypi" in searched_ecosystems
    assert stats["created"] == 2


# ── AEGIS ecosystem fallback tests ───────────────────────────────────────────


def test_aegis_ecosystems_extracts_values():
    """_aegis_ecosystems combines values from all entries."""
    flaw = SimpleNamespace(
        aegis_meta={
            "_ecosystems": [
                {"type": "AI-Bot", "value": ["npm"], "timestamp": "2026-01-01"},
                {"type": "AI-Bot", "value": ["npm", "pypi"], "timestamp": "2026-01-02"},
            ]
        }
    )
    result = _aegis_ecosystems(flaw)
    assert sorted(result) == ["npm", "npm", "pypi"]


def test_aegis_ecosystems_empty_when_no_aegis_meta():
    flaw = SimpleNamespace(aegis_meta={})
    assert _aegis_ecosystems(flaw) == []


def test_aegis_ecosystems_empty_when_no_ecosystems_key():
    flaw = SimpleNamespace(aegis_meta={"components": [{"value": ["foo"]}]})
    assert _aegis_ecosystems(flaw) == []


def test_aegis_ecosystems_lowercases():
    flaw = SimpleNamespace(
        aegis_meta={"_ecosystems": [{"type": "AI-Bot", "value": ["NPM"]}]}
    )
    assert _aegis_ecosystems(flaw) == ["npm"]


def test_aegis_ecosystems_passes_all_values():
    """_aegis_ecosystems returns raw values; canonical filtering happens downstream."""
    flaw = SimpleNamespace(
        aegis_meta={
            "_ecosystems": [
                {
                    "type": "AI-Bot",
                    "value": ["npm", "unknown_eco", "crates.io", "golang"],
                }
            ]
        }
    )
    result = _aegis_ecosystems(flaw)
    assert sorted(result) == ["crates.io", "golang", "npm", "unknown_eco"]


@pytest.mark.django_db
def test_sync_falls_back_to_aegis_ecosystem_when_no_osv(monkeypatch, ace_enabled):
    """When no UpstreamData exists but aegis_meta has ecosystem info,
    the AEGIS ecosystem is used as fallback."""
    flaw = FlawFactory(
        components=["ip-address"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta={
            "_ecosystems": [
                {"type": "AI-Bot", "value": ["npm"], "timestamp": "2026-01-01"}
            ]
        },
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == "npm"


@pytest.mark.django_db
def test_sync_osv_ecosystem_takes_precedence_over_aegis(monkeypatch, ace_enabled):
    """When both OSV component_ecosystems and aegis_meta have ecosystem info,
    the OSV ecosystem takes precedence."""
    flaw = FlawFactory(
        components=["redis"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta={
            "_ecosystems": [
                {"type": "AI-Bot", "value": ["pypi"], "timestamp": "2026-01-01"}
            ]
        },
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "purl": "pkg:npm/redis",
                "name": "redis",
                "ecosystem": "npm",
                "ranges": [],
                "versions": [],
            }
        ],
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == "npm"


@pytest.mark.django_db
def test_sync_no_ecosystem_when_neither_osv_nor_aegis(monkeypatch, ace_enabled):
    """Without UpstreamData and without aegis_meta ecosystems, falls back to empty."""
    flaw = FlawFactory(
        components=["curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta={},
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == ""


@pytest.mark.django_db
def test_sync_non_canonical_ecosystem_treated_as_empty(monkeypatch, ace_enabled):
    """Non-canonical ecosystem values (from any source) are converted to empty string."""
    flaw = FlawFactory(
        components=["foo"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta={
            "_ecosystems": [{"type": "AI-Bot", "value": ["not-a-real-ecosystem"]}]
        },
    )

    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == ""


# ── Pre-filter tests ──────────────────────────────────────────────────────────


@pytest.mark.django_db
def test_pre_filter_blocklist_skips():
    from collectors.component_mapping.models import BlocklistEntry

    BlocklistEntry.objects.create(name="gitlab", reason="Not shipped by Red Hat")
    flaw = FlawFactory(components=["GitLab"], embargoed=False)

    result = _pre_filter_component(flaw, "GitLab", "")

    assert result.action is PreFilterAction.SKIP
    assert result.label == LABEL_AUTO_REJECTED
    assert "auto-rejected" in result.reason
    assert "Not shipped by Red Hat" in result.reason


@pytest.mark.django_db
def test_pre_filter_allows_non_blocked():
    from collectors.component_mapping.models import StrictPackage

    StrictPackage.objects.create(name="openssl", repos=["rhel-9"])
    flaw = FlawFactory(components=["openssl"], embargoed=False)

    result = _pre_filter_component(flaw, "openssl", "")

    assert result.action is PreFilterAction.SEARCH
    assert result.label == LABEL_AUTO_AFFECTS
    assert "openssl" in result.resolved_names


@pytest.mark.django_db
def test_resolve_component_from_db():
    from collectors.component_mapping.models import ComponentMapEntry

    ComponentMapEntry.objects.create(name="Django", upstream_packages="python-django")

    assert _resolve_component("Django") == (["python-django"], True)
    assert _resolve_component("django") == (["python-django"], True)


@pytest.mark.django_db
def test_resolve_component_list_mapping():
    from collectors.component_mapping.models import ComponentMapEntry

    ComponentMapEntry.objects.create(
        name="Kafka", upstream_packages=["kafka", "kafka-clients"]
    )

    assert _resolve_component("Kafka") == (["kafka", "kafka-clients"], True)


@pytest.mark.django_db
def test_resolve_component_fallback_normalizes():
    assert _resolve_component("JetBrains YouTrack") == (["JetBrains-YouTrack"], False)


@pytest.mark.django_db
def test_sync_skips_blocked_component(monkeypatch, ace_enabled, mock_querier):
    from collectors.component_mapping.models import BlocklistEntry

    BlocklistEntry.objects.create(name="gitlab", reason="Not shipped")
    flaw = FlawFactory(
        components=["GitLab"],
        embargoed=False,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )

    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_querier({"gitlab": []}))

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 0
    assert flaw.labels.filter(name=LABEL_AUTO_REJECTED).exists()


@pytest.mark.django_db
def test_sync_blocked_component_skips_entire_flaw(
    monkeypatch, ace_enabled, mock_querier
):
    """If any component is blocklisted, the entire flaw is skipped."""
    from collectors.component_mapping.models import BlocklistEntry

    BlocklistEntry.objects.create(name="gitlab", reason="Not shipped")
    flaw = FlawFactory(
        components=["GitLab", "openssl"],
        embargoed=False,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )

    search_calls = []

    def _search(terms, **kwargs):
        search_calls.append(terms[0])
        qs = MagicMock()
        qs.filter.return_value.all.return_value = []
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 0
    assert stats["pre_filtered"] == 1
    assert search_calls == []
    assert flaw.labels.filter(name=LABEL_AUTO_REJECTED).exists()
    assert not flaw.labels.filter(name=LABEL_AUTO_AFFECTS).exists()


@pytest.mark.django_db
def test_sync_resolves_component_before_search(
    monkeypatch, ace_enabled, urllib3_results
):
    from collectors.component_mapping.models import (
        ComponentMapEntry,
        StrictPackage,
        VerifiedMapping,
    )

    ComponentMapEntry.objects.create(name="Django", upstream_packages="python-django")
    VerifiedMapping.objects.create(name="Django", upstream_package="python-django")
    StrictPackage.objects.create(name="python-django", repos=[])
    flaw = FlawFactory(
        components=["Django"],
        embargoed=False,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )

    search_terms = []

    def _search(terms, **kwargs):
        search_terms.append(terms[0])
        qs = MagicMock()
        qs.filter.return_value.all.return_value = []
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert search_terms == ["python-django"]


# ── Go stdlib / Chromium detection ────────────────────────────────────────────


def test_is_go_stdlib_component_true():
    comps = ["golang", "net/http"]
    assert _is_go_stdlib_component("golang", comps) is True
    assert _is_go_stdlib_component("net/http", comps) is True


def test_is_go_stdlib_component_false():
    comps = ["golang", "net/http"]
    assert _is_go_stdlib_component("openssl", comps) is False
    assert _is_go_stdlib_component("net/http", ["net/http"]) is False
    assert (
        _is_go_stdlib_component("github.com/foo/bar", ["golang", "github.com/foo/bar"])
        is False
    )


@pytest.mark.django_db
def test_pre_filter_go_stdlib_subcomponent_special():
    flaw = FlawFactory(components=["golang", "net/http"], embargoed=False)

    result = _pre_filter_component(flaw, "net/http", "")

    assert result.action is PreFilterAction.SPECIAL
    assert result.label == LABEL_AUTO_AFFECTS
    assert result.workflow is SpecialWorkflow.GO_STDLIB


@pytest.mark.django_db
def test_pre_filter_go_stdlib_golang_skipped():
    """The 'golang' component itself is skipped — Phase 1 of the handler covers it."""
    flaw = FlawFactory(components=["golang", "net/http"], embargoed=False)

    result = _pre_filter_component(flaw, "golang", "")

    assert result.action is PreFilterAction.MANUAL


@pytest.mark.django_db
def test_pre_filter_chromium_special():
    flaw = FlawFactory(components=["chromium"], embargoed=False)

    result = _pre_filter_component(flaw, "chromium", "")

    assert result.action is PreFilterAction.SPECIAL
    assert result.label == LABEL_AUTO_AFFECTS
    assert result.workflow is SpecialWorkflow.CHROMIUM


class _FakeAffectSettingsCustomChromium:
    chromium_components = ["my-chromium"]
    manual_triage_components: dict = {}


@pytest.mark.django_db
def test_pre_filter_chromium_components_configurable(monkeypatch):
    """Chromium detection uses the configured names, case-insensitively."""
    monkeypatch.setattr(
        "apps.ace.tasks.AffectSettings", _FakeAffectSettingsCustomChromium
    )
    flaw = FlawFactory(components=["my-chromium", "chromium"], embargoed=False)

    custom = _pre_filter_component(flaw, "my-chromium", "")
    default = _pre_filter_component(flaw, "chromium", "")

    assert custom.workflow is SpecialWorkflow.CHROMIUM
    assert default.workflow is SpecialWorkflow.NONE


# ── Cross-ecosystem guard ────────────────────────────────────────────────────


@pytest.mark.django_db
def test_pre_filter_cross_ecosystem_no_ecosystem():
    from collectors.component_mapping.models import CrossEcosystemName

    CrossEcosystemName.objects.create(name="redis", ecosystems=["npm", "pypi"])
    flaw = FlawFactory(components=["redis"], embargoed=False)

    result = _pre_filter_component(flaw, "redis", "")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "ecosystems" in result.reason


@pytest.mark.django_db
def test_pre_filter_cross_ecosystem_with_ecosystem_proceeds():
    from collectors.component_mapping.models import CrossEcosystemName, StrictPackage

    CrossEcosystemName.objects.create(name="redis", ecosystems=["npm", "pypi"])
    StrictPackage.objects.create(name="redis", repos=[])
    flaw = FlawFactory(components=["redis"], embargoed=False)

    result = _pre_filter_component(flaw, "redis", "npm")

    assert result.action is PreFilterAction.SEARCH


# ── Verified mapping guard ───────────────────────────────────────────────────


@pytest.mark.django_db
def test_pre_filter_unverified_mapping_manual_triage():
    from collectors.component_mapping.models import ComponentMapEntry

    ComponentMapEntry.objects.create(
        name="SomeGoLib", upstream_packages="github.com/foo/bar"
    )
    flaw = FlawFactory(components=["SomeGoLib"], embargoed=False)

    result = _pre_filter_component(flaw, "SomeGoLib", "")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "no verified source component mapping" in result.reason
    assert "SomeGoLib" in result.reason


@pytest.mark.django_db
def test_pre_filter_verified_mapping_proceeds():
    from collectors.component_mapping.models import (
        ComponentMapEntry,
        StrictPackage,
        VerifiedMapping,
    )

    ComponentMapEntry.objects.create(
        name="Vault", upstream_packages="github.com/hashicorp/vault"
    )
    VerifiedMapping.objects.create(
        name="Vault", upstream_package="github.com/hashicorp/vault"
    )
    StrictPackage.objects.create(name="github.com/hashicorp/vault", repos=[])
    flaw = FlawFactory(components=["Vault"], embargoed=False)

    result = _pre_filter_component(flaw, "Vault", "")

    assert result.action is PreFilterAction.SEARCH


@pytest.mark.django_db
@pytest.mark.parametrize(
    "packages",
    [
        ["a2wsgi", "python-a2wsgi"],
        ["python-a2wsgi", "a2wsgi"],
        ["serde", "rust-serde"],
        ["rust-serde", "serde"],
        ["nokogiri", "rubygem-nokogiri"],
        ["rubygem-nokogiri", "nokogiri"],
        ["Django", "Python-Django"],
    ],
)
def test_pre_filter_trusted_pair_auto_trusted(packages):
    from collectors.component_mapping.models import ComponentMapEntry, StrictPackage

    ComponentMapEntry.objects.create(name="mapped", upstream_packages=packages)
    StrictPackage.objects.create(name=packages[0].lower(), repos=[])
    flaw = FlawFactory(components=["mapped"], embargoed=False)

    result = _pre_filter_component(flaw, "mapped", "")

    assert result.action is PreFilterAction.SEARCH
    assert "no verified source component mapping" not in result.reason


@pytest.mark.django_db
@pytest.mark.parametrize(
    "packages",
    [
        ["kafka", "kafka-clients"],
        ["nodejs", "nodejs22", "nodejs24"],
        ["python-black", "psf/black"],
    ],
)
def test_pre_filter_non_trusted_pair_unverified_manual(packages):
    from collectors.component_mapping.models import ComponentMapEntry

    ComponentMapEntry.objects.create(name="mapped", upstream_packages=packages)
    flaw = FlawFactory(components=["mapped"], embargoed=False)

    result = _pre_filter_component(flaw, "mapped", "")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "no verified source component mapping" in result.reason


@pytest.mark.django_db
@pytest.mark.parametrize(
    "name,upstream",
    [
        ("avahi", "avahi"),
        ("Avahi", "avahi"),
        # a padded identity row must both pass the identity guard and
        # still match the strict package row after normalization
        ("avahi", " avahi "),
    ],
)
def test_pre_filter_identity_mapping_auto_trusted(name, upstream):
    """
    A component that resolves to exactly itself is inherently verified.

    Without the component_map row the space-to-dash fallback would resolve
    to the same name and skip the verified mapping guard entirely, so an
    explicit identity row (as component_map.json carries for plain RPM
    source package names) must not be treated as less trusted than no row.
    """
    from collectors.component_mapping.models import ComponentMapEntry, StrictPackage

    ComponentMapEntry.objects.create(name=name, upstream_packages=upstream)
    StrictPackage.objects.create(name=upstream.strip().lower(), repos=[])
    flaw = FlawFactory(components=[name], embargoed=False)

    result = _pre_filter_component(flaw, name, "")

    assert result.action is PreFilterAction.SEARCH
    assert result.label == LABEL_AUTO_AFFECTS
    assert "no verified source component mapping" not in result.reason


@pytest.mark.django_db
@pytest.mark.parametrize(
    "upstream",
    [
        "avahi-compat",  # single different name: a real mapping decision
        ["avahi", "avahi-glib"],  # multi-name: not an identity mapping
    ],
)
def test_pre_filter_identity_check_requires_exact_self_resolution(upstream):
    """
    Only exact self-resolution counts as an identity mapping. Anything that
    changes or extends the resolved names still requires verification.
    """
    from collectors.component_mapping.models import ComponentMapEntry

    ComponentMapEntry.objects.create(name="avahi", upstream_packages=upstream)
    flaw = FlawFactory(components=["avahi"], embargoed=False)

    result = _pre_filter_component(flaw, "avahi", "")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "no verified source component mapping" in result.reason


@pytest.mark.django_db
def test_pre_filter_non_trusted_pair_verified_proceeds():
    from collectors.component_mapping.models import (
        ComponentMapEntry,
        StrictPackage,
        VerifiedMapping,
    )

    ComponentMapEntry.objects.create(
        name="Kafka", upstream_packages=["kafka", "kafka-clients"]
    )
    VerifiedMapping.objects.create(name="Kafka", upstream_package="kafka")
    StrictPackage.objects.create(name="kafka", repos=[])
    flaw = FlawFactory(components=["Kafka"], embargoed=False)

    result = _pre_filter_component(flaw, "Kafka", "")

    assert result.action is PreFilterAction.SEARCH
    assert "no verified source component mapping" not in result.reason


# ── Manual-triage components guard ──────────────────────────────────────────


class _FakeAffectSettingsUnrestricted:
    chromium_components = []
    manual_triage_components = {"kernel": []}


class _FakeAffectSettingsEcosystemRestricted:
    chromium_components = []
    manual_triage_components = {"kernel": ["Linux", "cargo"]}


@pytest.mark.django_db
def test_pre_filter_manual_triage_component_unrestricted(monkeypatch):
    """An empty ecosystem list means the component is routed regardless of ecosystem."""
    monkeypatch.setattr(
        "apps.ace.tasks.AffectSettings", _FakeAffectSettingsUnrestricted
    )
    flaw = FlawFactory(components=["kernel"], embargoed=False)

    result = _pre_filter_component(flaw, "kernel", "pypi")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "manual triage" in result.reason


@pytest.mark.django_db
def test_pre_filter_manual_triage_component_kernel_subpackage(monkeypatch):
    """Kernel subpackages resolving to 'kernel' are also routed to manual triage."""
    from collectors.component_mapping.models import ComponentMapEntry

    monkeypatch.setattr(
        "apps.ace.tasks.AffectSettings", _FakeAffectSettingsUnrestricted
    )
    ComponentMapEntry.objects.create(name="kernel-devel", upstream_packages="kernel")
    flaw = FlawFactory(components=["kernel-devel"], embargoed=False)

    result = _pre_filter_component(flaw, "kernel-devel", "")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "configured for manual triage" in result.reason


@pytest.mark.django_db
def test_pre_filter_manual_triage_component_ecosystem_restricted(monkeypatch):
    """Restricting to specific ecosystems only routes matching ecosystems."""
    monkeypatch.setattr(
        "apps.ace.tasks.AffectSettings", _FakeAffectSettingsEcosystemRestricted
    )
    flaw = FlawFactory(components=["kernel"], embargoed=False)

    linux = _pre_filter_component(flaw, "kernel", "Linux")
    cargo = _pre_filter_component(flaw, "kernel", "cargo")
    pypi = _pre_filter_component(flaw, "kernel", "pypi")

    assert linux.action is PreFilterAction.MANUAL
    assert linux.label == LABEL_MANUAL_TRIAGE
    assert cargo.action is PreFilterAction.MANUAL
    assert cargo.label == LABEL_MANUAL_TRIAGE
    # A non-matching ecosystem is not manual-triage. Kernel is not a strict
    # package, so it falls through to potential-rejection and is still searched.
    assert pypi.action is PreFilterAction.SEARCH
    assert pypi.label == LABEL_POTENTIAL_REJECTION


# ── Semi-strict review ───────────────────────────────────────────────────────


@pytest.mark.django_db
def test_pre_filter_semi_strict_no_pick_manual_triage():
    from collectors.component_mapping.models import SemiStrictReviewEntry

    SemiStrictReviewEntry.objects.create(
        name="accelerator", data={"candidates": ["pkg-a", "pkg-b"], "pick": ""}
    )
    flaw = FlawFactory(components=["accelerator"], embargoed=False)

    result = _pre_filter_component(flaw, "accelerator", "")

    assert result.action is PreFilterAction.MANUAL
    assert result.label == LABEL_MANUAL_TRIAGE
    assert "ambiguous" in result.reason


@pytest.mark.django_db
def test_pre_filter_semi_strict_with_pick_uses_picked():
    from collectors.component_mapping.models import SemiStrictReviewEntry, StrictPackage

    SemiStrictReviewEntry.objects.create(
        name="accelerator", data={"candidates": ["pkg-a", "pkg-b"], "pick": "pkg-a"}
    )
    StrictPackage.objects.create(name="pkg-a", repos=[])
    flaw = FlawFactory(components=["accelerator"], embargoed=False)

    result = _pre_filter_component(flaw, "accelerator", "")

    assert result.action is PreFilterAction.SEARCH
    assert result.label == LABEL_AUTO_AFFECTS
    assert result.resolved_names == ["pkg-a"]


# ── Confidence / strict packages ─────────────────────────────────────────────


@pytest.mark.django_db
def test_pre_filter_strict_package_auto_affects():
    from collectors.component_mapping.models import StrictPackage

    StrictPackage.objects.create(name="openssl", repos=["rhel-9"])
    flaw = FlawFactory(components=["openssl"], embargoed=False)

    result = _pre_filter_component(flaw, "openssl", "")

    assert result.action is PreFilterAction.SEARCH
    assert result.label == LABEL_AUTO_AFFECTS


@pytest.mark.django_db
def test_pre_filter_non_strict_potential_rejection():
    flaw = FlawFactory(components=["unknown-pkg"], embargoed=False)

    result = _pre_filter_component(flaw, "unknown-pkg", "")

    assert result.action is PreFilterAction.SEARCH
    assert result.label == LABEL_POTENTIAL_REJECTION
    assert "not in the strict package list" in result.reason
    assert "low confidence" in result.reason


def test_sync_potential_rejection_is_searched(monkeypatch):
    """Low-confidence components are labeled potential-rejection and queried.

    A strict sibling is searched as well.
    """
    from collectors.component_mapping.models import StrictPackage

    monkeypatch.setattr("apps.ace.tasks.HAS_LIB_NEWTOPIA", True)
    StrictPackage.objects.create(name="openssl", repos=["rhel-9"])
    flaw = FlawFactory(
        components=["openssl", "unknown-pkg"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )
    search_terms = []

    def _search(terms, **kwargs):
        search_terms.append(terms[0])
        qs = MagicMock()
        filtered = MagicMock()
        filtered.all.return_value = []
        filtered.exclude.return_value = filtered
        qs.filter.return_value = filtered
        return qs

    querier = MagicMock()
    querier.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", querier)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert search_terms == ["openssl", "unknown-pkg"]
    assert stats["created"] == 0
    assert stats["pre_filtered"] == 0
    assert flaw.labels.filter(name=LABEL_AUTO_AFFECTS).exists()
    assert flaw.labels.filter(name=LABEL_POTENTIAL_REJECTION).exists()
    assert flaw.affects.count() == 0


def test_sync_does_not_set_impact_on_created_affects(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """ACE must not set impact on automatically created affects.

    Impact is intended to be an override of the Flaw's impact set explicitly by
    humans. Automation should leave it blank so that aggregated_impact falls back
    to the parent flaw's impact instead.
    """
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    for affect in flaw.affects.all():
        assert affect.impact == ""


# ── Chromium workflow ─────────────────────────────────────────────────────────


def test_handle_chromium_creates_affects(chromium_streams):
    from apps.ace.tasks import _handle_chromium

    flaw = FlawFactory(
        components=["chromium"], impact=Impact.IMPORTANT, embargoed=False
    )

    stats = _handle_chromium(flaw)

    assert stats["created"] == 2
    assert flaw.affects.filter(
        ps_update_stream="fedora-all", ps_component="chromium"
    ).exists()
    assert flaw.affects.filter(
        ps_update_stream="epel-all", ps_component="chromium"
    ).exists()
    assert all(affect.impact == "" for affect in flaw.affects.all())


@pytest.mark.django_db
def test_handle_chromium_no_advisory_skips_metadata(chromium_streams):
    """Without a Chrome blog reference, affects are created but metadata is unchanged."""
    from apps.ace.tasks import _handle_chromium

    flaw = FlawFactory(components=["chromium"], embargoed=False)
    original_statement = flaw.statement
    original_title = flaw.title

    stats = _handle_chromium(flaw)

    assert stats["created"] == 2
    flaw.refresh_from_db()
    assert flaw.statement == original_statement
    assert flaw.title == original_title
    assert flaw.cvss_scores.count() == 0


@pytest.mark.django_db
def test_handle_chromium_with_advisory(monkeypatch, chromium_streams):
    """With a parseable advisory, statement/title/CVSS are set."""
    from apps.ace.constants import CHROMIUM_STATEMENT
    from apps.ace.tasks import _handle_chromium

    flaw = FlawFactory(components=["chromium"], impact="LOW", embargoed=False)

    monkeypatch.setattr(
        "apps.ace.tasks._parse_chrome_advisory",
        lambda url, cve: {
            "title": "chromium-browser: Use after free in USB",
            "cve_description": "A use after free flaw was found in USB.",
            "impact": "IMPORTANT",
        },
    )
    # Add a reference so the advisory path triggers
    from osidb.models.flaw.reference import FlawReference

    FlawReference(
        flaw=flaw,
        url="https://chromereleases.googleblog.com/2025/04/test.html",
        type=FlawReference.FlawReferenceType.EXTERNAL,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    ).save(raise_validation_error=False)

    stats = _handle_chromium(flaw)

    flaw.refresh_from_db()
    assert stats["created"] == 2
    assert flaw.statement == CHROMIUM_STATEMENT
    assert flaw.title == "chromium-browser: Use after free in USB"
    assert flaw.cve_description == "A use after free flaw was found in USB."
    assert flaw.cvss_scores.filter(issuer="RH", version="V3").exists()


@pytest.mark.django_db
def test_handle_chromium_keeps_concurrent_assist_meta(monkeypatch, chromium_streams):
    """Chromium save must not overwrite assist_meta written by a concurrent task."""
    from apps.ace.tasks import _handle_chromium
    from osidb.models.flaw.reference import FlawReference

    flaw = FlawFactory(components=["chromium"], impact="LOW", embargoed=False)
    monkeypatch.setattr(
        "apps.ace.tasks._parse_chrome_advisory",
        lambda url, cve: {
            "title": "chromium-browser: Use after free in USB",
            "cve_description": "A use after free flaw was found in USB.",
            "impact": "IMPORTANT",
        },
    )
    # Add a reference so the advisory path triggers
    FlawReference(
        flaw=flaw,
        url="https://chromereleases.googleblog.com/2025/04/test.html",
        type=FlawReference.FlawReferenceType.EXTERNAL,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    ).save(raise_validation_error=False)
    # another task writes assist_meta after this instance was loaded
    Flaw.objects.filter(pk=flaw.pk).update(
        auto_timestamps=False, assist_meta={"ace": {"trigger": "other task"}}
    )

    _handle_chromium(flaw)
    flaw.refresh_from_db()
    assert flaw.assist_meta == {"ace": {"trigger": "other task"}}
    assert flaw.title == "chromium-browser: Use after free in USB"


@pytest.mark.django_db
def test_handle_chromium_idempotent(chromium_streams):
    from apps.ace.tasks import _handle_chromium

    flaw = FlawFactory(components=["chromium"], embargoed=False)

    first = _handle_chromium(flaw)
    second = _handle_chromium(flaw)

    assert first["created"] == 2
    assert second["created"] == 0
    assert flaw.affects.count() == 2


@pytest.mark.django_db
def test_handle_chromium_skips_cvss_if_exists(monkeypatch, chromium_streams):
    from apps.ace.tasks import _handle_chromium
    from osidb.models.flaw.cvss import FlawCVSS
    from osidb.models.flaw.reference import FlawReference

    flaw = FlawFactory(components=["chromium"], impact="IMPORTANT", embargoed=False)

    FlawCVSS.objects.create_cvss(
        flaw=flaw,
        issuer=FlawCVSS.CVSSIssuer.REDHAT,
        version=FlawCVSS.CVSSVersion.VERSION3,
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    ).save()

    monkeypatch.setattr(
        "apps.ace.tasks._parse_chrome_advisory",
        lambda url, cve: {
            "title": "test",
            "cve_description": "test",
            "impact": "IMPORTANT",
        },
    )
    FlawReference(
        flaw=flaw,
        url="https://chromereleases.googleblog.com/2025/04/test.html",
        type=FlawReference.FlawReferenceType.EXTERNAL,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    ).save(raise_validation_error=False)

    _handle_chromium(flaw)

    assert (
        flaw.cvss_scores.filter(
            issuer=FlawCVSS.CVSSIssuer.REDHAT,
            version=FlawCVSS.CVSSVersion.VERSION3,
        ).count()
        == 1
    )


@pytest.mark.django_db
def test_sync_chromium_applies_manual_triage(ace_enabled, chromium_streams):
    """Chromium CVEs get manual-triage so no trackers are filed (OSIDB-5873)."""
    from apps.ace.constants import CHROMIUM_MANUAL_TRIAGE_REASON

    flaw = FlawFactory(
        components=["chromium"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    label = WorkflowLabel.objects.get(flaw=flaw, name=LABEL_MANUAL_TRIAGE)
    assert label.reason == CHROMIUM_MANUAL_TRIAGE_REASON


# ── Go stdlib workflow ────────────────────────────────────────────────────────


@pytest.mark.django_db
def test_handle_go_stdlib_preserves_existing_affects(
    monkeypatch, ace_enabled, mock_querier
):
    """Existing affects are preserved — no replace/delete behavior."""
    from apps.ace.tasks import _handle_go_stdlib

    flaw = FlawFactory(components=["golang", "net/http"], embargoed=False)

    existing = Affect(
        flaw=flaw,
        ps_update_stream="hummingbird-1",
        ps_component="golang-existing",
        affectedness=Affect.AffectAffectedness.NEW,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
        created_by="AffectCreationEngine",
        updated_by="AffectCreationEngine",
    )
    existing.save(raise_validation_error=False)

    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_querier({}))

    _handle_go_stdlib(flaw, "net/http", ["hummingbird-1"], [])

    assert flaw.affects.filter(ps_component="golang-existing").exists()


@pytest.mark.django_db
def test_handle_go_stdlib_sets_flaw_assist_meta(monkeypatch, mock_querier):
    from apps.ace.tasks import _handle_go_stdlib

    flaw = FlawFactory(components=["golang", "net/http"], embargoed=False)
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_querier({}))

    _handle_go_stdlib(flaw, "net/http", ["hummingbird-1"], [], trigger="test trigger")

    flaw.refresh_from_db()
    go_meta = flaw.assist_meta["go_stdlib"]
    assert go_meta["trigger"] == "test trigger"
    assert "tool_name" in go_meta
    assert len(go_meta["queries"]) >= 1
    assert "phase4_created" in go_meta


@pytest.mark.django_db
def test_handle_go_stdlib_preserves_analyst_affects(
    monkeypatch, ace_enabled, mock_querier
):
    """Replace mode does not delete analyst-created or non-NEW affects."""
    from apps.ace.tasks import _handle_go_stdlib

    flaw = FlawFactory(components=["golang", "net/http"], embargoed=False)

    # Create an analyst-created affect (not by ACE)
    analyst_affect = Affect(
        flaw=flaw,
        ps_update_stream="rhel-9.6.z",
        ps_component="golang",
        affectedness=Affect.AffectAffectedness.AFFECTED,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
        created_by="analyst@redhat.com",
        updated_by="analyst@redhat.com",
    )
    analyst_affect.save(raise_validation_error=False)

    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_querier({}))

    _handle_go_stdlib(flaw, "net/http", ["hummingbird-1"], [])

    # Analyst-created affect should be preserved
    assert flaw.affects.filter(
        ps_component="golang", created_by="analyst@redhat.com"
    ).exists()


@pytest.mark.django_db
def test_handle_go_stdlib_phase4_creates_builder_affects(
    monkeypatch, ace_enabled, mock_querier
):
    """Phase 4 creates golang-builder-container affects from PsModule active streams."""
    from apps.ace.constants import GO_STDLIB_BUILDER_PURL
    from apps.ace.tasks import _handle_go_stdlib

    flaw = FlawFactory(
        components=["golang", "net/http"], impact=Impact.IMPORTANT, embargoed=False
    )

    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_querier({}))

    # Create a PsModule with active streams for Phase 4
    stream1 = PsUpdateStreamFactory(name="openshift-4.16.z")
    stream2 = PsUpdateStreamFactory(name="openshift-4.17.z")
    ps_module = stream1.ps_module
    ps_module.name = "openshift-4"
    ps_module.save()

    # Link streams as active
    stream1.active_to_ps_module = ps_module
    stream1.save()
    stream2.ps_module = ps_module
    stream2.active_to_ps_module = ps_module
    stream2.save()

    _handle_go_stdlib(flaw, "net/http", ["hummingbird-1"], [])

    # Rerunning the workflow must not create duplicate builder affects
    _handle_go_stdlib(flaw, "net/http", ["hummingbird-1"], [])

    builder_affects = flaw.affects.filter(
        ps_component="rh-osbs/openshift-golang-builder"
    )
    assert builder_affects.count() == 2
    for a in builder_affects:
        assert str(a.purl) == GO_STDLIB_BUILDER_PURL
        assert a.affectedness == Affect.AffectAffectedness.AFFECTED
        assert a.resolution == Affect.AffectResolution.DELEGATED
        assert a.impact == ""


# ── Purl-less OSV entries (Linux kernel CVE-2026-64189) ──────────────────────


@pytest.mark.django_db
def test_sync_passes_ecosystem_for_purl_less_entry(
    monkeypatch, ace_enabled, mock_querier, cve_2026_64189_osv_payload, result
):
    """
    End-to-end test for purl-less OSV entries (Linux kernel case).

    CVE-2026-64189 has an OSV entry with name="Kernel", ecosystem="Linux" but no PURL.
    This tests that:
    1. OSV collector extracts the purl-less entry into upstream_purls
    2. component_ecosystems derives ecosystem="generic" from ecosystem="Linux"
    3. NewtopiaQuerier.search() receives ecosystem="generic" parameter
    4. Affects are created correctly for kernel packages returned by lib-newtopia
    """
    from collectors.osv.collectors import OSVCollector

    # Create flaw with kernel component
    flaw = FlawFactory(
        components=["kernel"],
        embargoed=False,
        cve_id="CVE-2026-64189",
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )

    # Extract upstream_purls from the real OSV payload
    _osv_id, _cve_ids, content = OSVCollector().extract_content(
        cve_2026_64189_osv_payload
    )

    # Verify purl-less entry was extracted
    assert len(content["upstream_purls"]) == 1
    kernel_entry = content["upstream_purls"][0]
    assert kernel_entry["purl"] == ""
    assert kernel_entry["name"] == "Kernel"
    assert kernel_entry["ecosystem"] == "Linux"
    assert len(kernel_entry["ranges"]) == 7  # All 7 version ranges from OSV

    # Store upstream data on the flaw
    from osidb.models import UpstreamData

    UpstreamData.objects.create(
        flaw=flaw,
        source=UpstreamData.Source.OSV,
        upstream_purls=content["upstream_purls"],
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    )

    # Verify component_ecosystems maps Linux -> generic
    upstream = flaw.upstream_data.first()
    assert upstream.component_ecosystems == {"kernel": ["generic"]}

    # Mock lib-newtopia to return a kernel package
    kernel_results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/kernel@6.5.0-1.el9?arch=src"),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/kernel@6.5.0-1.el9?arch=src", StubOsvStatus.AFFECTED, "6.5.0"
    )

    # Track what ecosystem parameter was passed to newtopia
    search_kwargs = []

    def _search(terms, **kwargs):
        search_kwargs.append(kwargs)
        component = terms[0]
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = kernel_results if component == "kernel" else []
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    # Run the sync
    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    # Verify ecosystem="generic" was passed to newtopia
    assert len(search_kwargs) == 1
    assert search_kwargs[0]["ecosystem"] == "generic"
    assert search_kwargs[0]["strict"] is True

    # Verify affect was created
    assert stats["created"] == 1
    assert flaw.affects.count() == 1
    affect = flaw.affects.first()
    assert affect.ps_component == "kernel"
    assert affect.ps_update_stream == "rhel-9.8.z"
    assert str(affect.purl) == "pkg:rpm/redhat/kernel@6.5.0-1.el9?arch=src"


# ── Workflow gate tests ───────────────────────────────────────────────────────


def test_sync_skips_flaw_not_in_default_workflow(monkeypatch, ace_enabled):
    """Flaws in the MANUAL workflow must not get auto-affects."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="MANUAL", workflow_state="TRIAGE"
    )

    result = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert result == {"skipped_reason": "workflow gate: not eligible"}
    assert flaw.affects.count() == 0


def test_sync_skips_flaw_with_empty_workflow(monkeypatch, ace_enabled):
    """Legacy flaws with no workflow classification must be skipped."""
    flaw = FlawFactory(components=["openssl"], workflow_name="", workflow_state="")

    result = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert result == {"skipped_reason": "workflow gate: not eligible"}
    assert flaw.affects.count() == 0


def test_sync_skips_flaw_in_new_state(monkeypatch, ace_enabled):
    """Flaws in DEFAULT/NEW (not yet triaged) must be skipped."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="NEW"
    )

    result = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert result == {"skipped_reason": "workflow gate: not eligible"}
    assert flaw.affects.count() == 0


def test_sync_skips_flaw_in_done_state(monkeypatch, ace_enabled):
    """Flaws in DEFAULT/DONE must be skipped."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="DONE"
    )

    result = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert result == {"skipped_reason": "workflow gate: not eligible"}
    assert flaw.affects.count() == 0


def test_sync_runs_for_eligible_default_workflow_states(
    monkeypatch, ace_enabled, mock_querier
):
    """ACE must run for all intermediate DEFAULT states (TRIAGE through SECONDARY_ASSESSMENT)."""
    eligible_states = (
        "TRIAGE",
        "ANALYSIS",
        "PRE_SECONDARY_ASSESSMENT",
        "SECONDARY_ASSESSMENT",
    )
    for state in eligible_states:
        querier = mock_querier({"openssl": []})
        monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", querier)
        flaw = FlawFactory(
            components=["openssl"], workflow_name="DEFAULT", workflow_state=state
        )

        result = sync_flaw_affects_from_newcli(str(flaw.uuid))

        assert "skipped_reason" not in result, (
            f"Expected ACE to run for workflow_state={state!r}, got {result}"
        )
        assert querier.return_value.search.called, (
            f"Expected NewtopiaQuerier.search to be called for workflow_state={state!r}"
        )


def test_sync_runs_for_eligible_review_workflow_states(
    monkeypatch, ace_enabled, mock_querier
):
    """ACE must run for REVIEW states after NEW."""
    eligible_states = (
        "TRIAGE",
        "ANALYSIS",
        "PRE_SECONDARY_ASSESSMENT",
    )
    for state in eligible_states:
        querier = mock_querier({"openssl": []})
        monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", querier)
        flaw = FlawFactory(
            components=["openssl"], workflow_name="REVIEW", workflow_state=state
        )

        result = sync_flaw_affects_from_newcli(str(flaw.uuid))

        assert "skipped_reason" not in result, (
            f"Expected ACE to run for REVIEW/{state}, got {result}"
        )
        assert querier.return_value.search.called, (
            f"Expected NewtopiaQuerier.search to be called for REVIEW/{state}"
        )


def test_sync_skips_flaw_in_review_new_state(monkeypatch, ace_enabled):
    """Flaws in REVIEW/NEW must be skipped."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="REVIEW", workflow_state="NEW"
    )

    result = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert result == {"skipped_reason": "workflow gate: not eligible"}
    assert flaw.affects.count() == 0


# ── Signal handler tests ──────────────────────────────────────────────────────


class _FakeSettings:
    auto_create = True


@pytest.fixture
def signal_ace_enabled(monkeypatch):
    """Patch AffectSettings so the signal handler's auto_create gate is open."""
    monkeypatch.setattr("apps.ace.signals.AffectSettings", _FakeSettings)


def _count_enqueues(monkeypatch):
    """Replace transaction.on_commit with a counter; return the counter list."""
    calls = []
    monkeypatch.setattr("django.db.transaction.on_commit", lambda fn: calls.append(fn))
    return calls


def _ace_enqueues(calls):
    return [fn for fn in calls if fn.__qualname__.startswith("_enqueue_ace")]


@pytest.mark.enable_signals
def test_signal_enqueues_on_components_change_in_eligible_state(
    monkeypatch, signal_ace_enabled
):
    """Changing components while eligible enqueues hummingbird only, not ACE."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    flaw.components = ["openssl", "gnutls"]
    flaw.save()

    assert [fn.__qualname__ for fn in calls] == [
        "_enqueue_hummingbird.<locals>.enqueue_sync"
    ]


@pytest.mark.enable_signals
def test_signal_qualifies_on_triage_promotion_with_strict_component(
    monkeypatch, signal_ace_enabled
):
    """NEW to TRIAGE qualifies once. A strict component applies auto-affects, which enqueues ACE."""
    from apps.workflows.signals import classification_changed
    from collectors.component_mapping.models import StrictPackage

    StrictPackage.objects.create(name="openssl", repos=["rhel-9"])
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": "NEW"},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    assert [fn.__qualname__ for fn in calls] == [
        "qualify_flaw_on_first_entry.<locals>.qualify_on_commit"
    ]
    calls[0]()

    flaw.refresh_from_db()
    assert flaw.labels.filter(name=LABEL_AUTO_AFFECTS).exists()
    assert flaw.assist_meta["ace_qualified"]["labels"] == [LABEL_AUTO_AFFECTS]
    assert len(_ace_enqueues(calls)) == 1


@pytest.mark.enable_signals
def test_signal_qualification_potential_rejection_does_not_enqueue_ace(
    monkeypatch, signal_ace_enabled
):
    """A non-strict component is labeled and does not enqueue affect creation."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["unknown-pkg"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": "NEW"},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    calls[0]()

    flaw.refresh_from_db()
    assert flaw.labels.filter(name=LABEL_POTENTIAL_REJECTION).exists()
    assert not flaw.labels.filter(name=LABEL_AUTO_AFFECTS).exists()
    assert _ace_enqueues(calls) == []


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_on_triage_promotion_without_components(
    monkeypatch, signal_ace_enabled
):
    """Promoting to TRIAGE with no components and no catalog must not enqueue ACE."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(components=[], workflow_name="DEFAULT", workflow_state="TRIAGE")
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": "NEW"},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_for_non_default_workflow(
    monkeypatch, signal_ace_enabled
):
    """Changing components in the MANUAL workflow must not enqueue ACE, but hummingbird fires."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="MANUAL", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    flaw.components = ["openssl", "gnutls"]
    flaw.save()

    # Hummingbird fires (no workflow gate), ACE doesn't (MANUAL workflow)
    assert len(calls) == 1
    enqueued = [fn.__qualname__ for fn in calls]
    assert enqueued == ["_enqueue_hummingbird.<locals>.enqueue_sync"]


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_for_new_state(monkeypatch, signal_ace_enabled):
    """Changing components while still in NEW state must not enqueue ACE, but hummingbird fires."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    calls = _count_enqueues(monkeypatch)

    flaw.components = ["openssl", "gnutls"]
    flaw.save()

    # Hummingbird fires (no workflow gate), ACE doesn't (NEW state)
    assert len(calls) == 1
    enqueued = [fn.__qualname__ for fn in calls]
    assert enqueued == ["_enqueue_hummingbird.<locals>.enqueue_sync"]


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_for_done_state(monkeypatch, signal_ace_enabled):
    """Changing components while in DONE state must not enqueue ACE, but hummingbird fires."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="DONE"
    )
    calls = _count_enqueues(monkeypatch)

    flaw.components = ["openssl", "gnutls"]
    flaw.save()

    # Hummingbird fires (no workflow gate), ACE doesn't (DONE state)
    assert len(calls) == 1
    enqueued = [fn.__qualname__ for fn in calls]
    assert enqueued == ["_enqueue_hummingbird.<locals>.enqueue_sync"]


@pytest.mark.enable_signals
def test_signal_qualifies_on_empty_to_triage_promotion(monkeypatch, signal_ace_enabled):
    """Legacy flaw (empty workflow) promoted straight to TRIAGE is qualified once."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": ""},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    assert [fn.__qualname__ for fn in calls] == [
        "qualify_flaw_on_first_entry.<locals>.qualify_on_commit"
    ]


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_on_empty_to_new_transition(
    monkeypatch, signal_ace_enabled
):
    """Transitioning from empty to NEW must not enqueue ACE — NEW is still a blocked state."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": ""},
        new_classification={"workflow": "DEFAULT", "state": "NEW"},
    )

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_on_new_to_done_transition(
    monkeypatch, signal_ace_enabled
):
    """Transitioning from NEW to DONE (skipping triage) must not enqueue ACE."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="DONE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": "NEW"},
        new_classification={"workflow": "DEFAULT", "state": "DONE"},
    )

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_on_within_eligible_state_change(
    monkeypatch, signal_ace_enabled
):
    """Moving between eligible states (TRIAGE→ANALYSIS) without component changes must not re-enqueue ACE."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="ANALYSIS"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
        new_classification={"workflow": "DEFAULT", "state": "ANALYSIS"},
    )

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_signal_does_not_enqueue_on_component_reorder(monkeypatch, signal_ace_enabled):
    """
    ACE signal handler does not fire when components are reordered without actual change.
    Regression test: ensures set comparison is used instead of list comparison.
    """
    flaw = FlawFactory(
        components=["openssl", "curl", "python"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )
    calls = _count_enqueues(monkeypatch)

    # Reorder components without adding/removing any
    flaw.components = ["python", "openssl", "curl"]
    flaw.save()

    # Should not fire because the set of components hasn't changed
    # (both ACE and hummingbird use set comparison)
    assert len(calls) == 0


@pytest.mark.enable_signals
def test_signal_does_not_qualify_on_rejected_to_default(
    monkeypatch, signal_ace_enabled
):
    """Leaving REJECTED does not qualify or enqueue ACE."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "REJECTED", "state": "DONE"},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    assert calls == []


@pytest.mark.enable_signals
def test_signal_does_not_qualify_on_done_to_secondary_assessment(
    monkeypatch, signal_ace_enabled
):
    """Leaving DONE does not qualify or enqueue ACE."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="SECONDARY_ASSESSMENT",
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "DEFAULT", "state": "DONE"},
        new_classification={"workflow": "DEFAULT", "state": "SECONDARY_ASSESSMENT"},
    )

    assert calls == []


@pytest.mark.enable_signals
def test_signal_does_not_qualify_on_manual_to_default(monkeypatch, signal_ace_enabled):
    """MANUAL to DEFAULT does not qualify or enqueue ACE."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "MANUAL", "state": "TRIAGE"},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    assert calls == []


@pytest.mark.enable_signals
def test_signal_qualifies_on_unembargo(monkeypatch, signal_ace_enabled):
    """Making an embargoed flaw public is its first chance to be qualified."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "EMBARGOED", "state": "SECONDARY_ASSESSMENT"},
        new_classification={"workflow": "DEFAULT", "state": "TRIAGE"},
    )

    assert [fn.__qualname__ for fn in calls] == [
        "qualify_flaw_on_first_entry.<locals>.qualify_on_commit"
    ]


@pytest.mark.enable_signals
def test_signal_qualifies_on_review_triage_promotion_with_strict_component(
    monkeypatch, signal_ace_enabled
):
    """REVIEW/NEW to REVIEW/TRIAGE qualifies once and enqueues ACE for a strict component."""
    from apps.workflows.signals import classification_changed
    from collectors.component_mapping.models import StrictPackage

    StrictPackage.objects.create(name="openssl", repos=["rhel-9"])
    flaw = FlawFactory(
        components=["openssl"], workflow_name="REVIEW", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "REVIEW", "state": "NEW"},
        new_classification={"workflow": "REVIEW", "state": "TRIAGE"},
    )

    assert [fn.__qualname__ for fn in calls] == [
        "qualify_flaw_on_first_entry.<locals>.qualify_on_commit"
    ]
    calls[0]()

    flaw.refresh_from_db()
    assert flaw.labels.filter(name=LABEL_AUTO_AFFECTS).exists()
    assert flaw.assist_meta["ace_qualified"]["labels"] == [LABEL_AUTO_AFFECTS]
    assert len(_ace_enqueues(calls)) == 1


@pytest.mark.enable_signals
def test_signal_qualifies_on_unembargo_to_review(monkeypatch, signal_ace_enabled):
    """Leaving EMBARGOED for REVIEW/TRIAGE is the first chance to qualify."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="REVIEW", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "EMBARGOED", "state": "SECONDARY_ASSESSMENT"},
        new_classification={"workflow": "REVIEW", "state": "TRIAGE"},
    )

    assert [fn.__qualname__ for fn in calls] == [
        "qualify_flaw_on_first_entry.<locals>.qualify_on_commit"
    ]


@pytest.mark.enable_signals
def test_signal_does_not_qualify_on_review_state_change(
    monkeypatch, signal_ace_enabled
):
    """Moving REVIEW/TRIAGE to REVIEW/ANALYSIS does not qualify again."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="REVIEW", workflow_state="ANALYSIS"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "REVIEW", "state": "TRIAGE"},
        new_classification={"workflow": "REVIEW", "state": "ANALYSIS"},
    )

    assert calls == []


@pytest.mark.enable_signals
def test_signal_does_not_qualify_on_review_to_default(monkeypatch, signal_ace_enabled):
    """Approval that moves REVIEW/TRIAGE to DEFAULT does not qualify again."""
    from apps.workflows.signals import classification_changed

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="ANALYSIS"
    )
    calls = _count_enqueues(monkeypatch)

    classification_changed.send(
        sender=Flaw,
        instance=flaw,
        old_classification={"workflow": "REVIEW", "state": "TRIAGE"},
        new_classification={"workflow": "DEFAULT", "state": "ANALYSIS"},
    )

    assert calls == []


@pytest.mark.enable_signals
def test_ace_triggers_when_workflow_changes_on_same_save(
    monkeypatch, signal_ace_enabled
):
    """
    Regression test for CVE-2026-47850: when components are set and workflow
    transitions to TRIAGE in the same save (e.g. AEGIS submission), qualification
    must see the committed components and the new state.

    Previously, ACE used a pre_save handler that could fire before the workflow
    pre_save handler updated workflow_state, causing ACE to see the old state
    ("NEW") and skip.
    """
    flaw = FlawFactory(
        components=["openssl"],
        embargoed=False,
        impact="LOW",
        cwe_id="",  # Keeps the real classifier in NEW until the save below.
        workflow_name="DEFAULT",
        workflow_state="NEW",
        task_key="OSIM-12345",  # Required for adjust_classification to run
    )
    calls = _count_enqueues(monkeypatch)

    # Mock classify() to return TRIAGE so adjust_classification detects a change
    def mock_classify(self):
        return {"workflow": "DEFAULT", "state": "TRIAGE"}

    monkeypatch.setattr("apps.workflows.workflow.WorkflowModel.classify", mock_classify)

    # Simulate what happens during a save: components change
    flaw.components = ["org.springframework.data/spring-data-rest-webmvc"]
    flaw.save()

    names = [fn.__qualname__ for fn in calls]
    assert "qualify_flaw_on_first_entry.<locals>.qualify_on_commit" in names
    assert "_enqueue_hummingbird.<locals>.enqueue_sync" in names

    next(fn for fn in calls if "qualify_on_commit" in fn.__qualname__)()
    flaw.refresh_from_db()
    assert flaw.workflow_state == "TRIAGE"
    assert flaw.assist_meta["ace_qualified"]["labels"] == [LABEL_POTENTIAL_REJECTION]
    assert flaw.labels.filter(name=LABEL_POTENTIAL_REJECTION).exists()
    assert _ace_enqueues(calls) == []


def test_apply_label_persists_reason():
    """Test that _apply_label persists the reason field."""
    from apps.ace.tasks import _apply_label
    from osidb.models.flaw.label import WorkflowLabel

    flaw = FlawFactory()

    _apply_label(flaw, "manual-triage", reason="Test reason for manual triage")

    label = WorkflowLabel.objects.get(flaw=flaw, name="manual-triage")
    assert label.reason == "Test reason for manual triage"


def test_apply_label_does_not_overwrite_reason():
    """Test that _apply_label does not overwrite existing reason."""
    from apps.ace.tasks import _apply_label
    from osidb.models.flaw.label import WorkflowLabel

    flaw = FlawFactory()

    # First call creates with reason1
    _apply_label(flaw, "manual-triage", reason="First reason")

    # Second call should not overwrite
    _apply_label(flaw, "manual-triage", reason="Second reason")

    label = WorkflowLabel.objects.get(flaw=flaw, name="manual-triage")
    assert label.reason == "First reason"


def test_qualification_does_not_repeat_after_stamp():
    """A second pass does not re-apply labels removed after the first check."""
    from apps.ace.tasks import qualify_flaw_for_ace

    flaw = FlawFactory(
        components=["unknown-pkg"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    qualify_flaw_for_ace(str(flaw.uuid))
    flaw.refresh_from_db()
    assert flaw.labels.filter(name=LABEL_POTENTIAL_REJECTION).exists()

    flaw.labels.filter(name=LABEL_POTENTIAL_REJECTION).delete()
    qualify_flaw_for_ace(str(flaw.uuid))

    flaw.refresh_from_db()
    assert not flaw.labels.filter(name=LABEL_POTENTIAL_REJECTION).exists()
    assert flaw.assist_meta["ace_qualified"]["labels"] == [LABEL_POTENTIAL_REJECTION]


def test_qualification_rolls_back_stamp_when_label_fails(monkeypatch):
    """A label failure must not leave ace_qualified set."""
    from apps.ace.tasks import qualify_flaw_for_ace

    flaw = FlawFactory(
        components=["unknown-pkg"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    def fail_label(*args, **kwargs):
        raise RuntimeError("label failed")

    monkeypatch.setattr("apps.ace.tasks._apply_label", fail_label)

    with pytest.raises(RuntimeError, match="label failed"):
        qualify_flaw_for_ace(str(flaw.uuid))

    flaw.refresh_from_db()
    assert "ace_qualified" not in (flaw.assist_meta or {})
    assert not flaw.labels.exists()


def test_qualification_blocklist_applies_only_auto_rejected():
    from apps.ace.tasks import qualify_flaw_for_ace
    from collectors.component_mapping.models import BlocklistEntry, StrictPackage

    BlocklistEntry.objects.create(name="gitlab", reason="Not shipped")
    StrictPackage.objects.create(name="openssl", repos=["rhel-9"])
    flaw = FlawFactory(
        components=["GitLab", "openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )

    qualify_flaw_for_ace(str(flaw.uuid))

    flaw.refresh_from_db()
    assert flaw.labels.filter(name=LABEL_AUTO_REJECTED).exists()
    assert not flaw.labels.filter(name=LABEL_AUTO_AFFECTS).exists()
    assert flaw.assist_meta["ace_qualified"]["labels"] == [LABEL_AUTO_REJECTED]


@pytest.mark.enable_signals
def test_auto_affects_label_enqueues_ace(monkeypatch, signal_ace_enabled):
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)

    WorkflowLabel.objects.create(flaw=flaw, name=LABEL_AUTO_AFFECTS)

    assert len(_ace_enqueues(calls)) == 1


@pytest.mark.enable_signals
def test_recreating_existing_auto_affects_label_does_not_enqueue(
    monkeypatch, signal_ace_enabled
):
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    calls = _count_enqueues(monkeypatch)
    WorkflowLabel.objects.create(flaw=flaw, name=LABEL_AUTO_AFFECTS)
    assert len(_ace_enqueues(calls)) == 1

    WorkflowLabel.objects.get_or_create(flaw=flaw, name=LABEL_AUTO_AFFECTS)

    assert len(_ace_enqueues(calls)) == 1


@pytest.mark.enable_signals
def test_deleting_auto_affects_label_does_not_enqueue(monkeypatch, signal_ace_enabled):
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    label = WorkflowLabel.objects.create(flaw=flaw, name=LABEL_AUTO_AFFECTS)
    calls = _count_enqueues(monkeypatch)

    label.delete()

    assert calls == []


@pytest.mark.enable_signals
def test_auto_affects_label_on_ineligible_flaw_skips(
    monkeypatch, signal_ace_enabled, ace_enabled
):
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    calls = _count_enqueues(monkeypatch)
    WorkflowLabel.objects.create(flaw=flaw, name=LABEL_AUTO_AFFECTS)

    ran = {}

    def delay(flaw_id, trigger="unknown"):
        ran["result"] = sync_flaw_affects_from_newcli(flaw_id, trigger=trigger)

    monkeypatch.setattr("apps.ace.tasks.sync_flaw_affects_from_newcli.delay", delay)
    calls[0]()

    assert ran["result"] == {"skipped_reason": "workflow gate: not eligible"}


# ============================================================================
# Hummingbird-specific tests
# ============================================================================


@pytest.mark.parametrize("impact", ["LOW", "MODERATE", "IMPORTANT", "CRITICAL"])
@pytest.mark.enable_signals
def test_hummingbird_sync_resolves_without_osv_match(
    monkeypatch, ace_enabled, mock_querier, result, impact
):
    """OSIDB-5870: internal Hummingbird builds need no upstream OSV match."""
    from apps.ace.tasks import sync_hummingbird_affects

    module = PsModuleFactory(name="hummingbird-1", bts_key="HUM")
    stream = PsUpdateStreamFactory(
        name="hummingbird-1", ps_module=module, default_to_ps_module=module
    )
    flaw = FlawFactory(components=["grafana"], impact=impact, workflow_state="NEW")

    # No ACE creation or generic affect-resolution policy should run for HUM.
    def unexpected(*args, **kwargs):
        pytest.fail("Hummingbird must not use the ACE resolution path")

    monkeypatch.setattr("apps.ace.tasks._sync_affects_from_results", unexpected)
    monkeypatch.setattr(Affect, "auto_resolve", unexpected)
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier(
            {"grafana": [result(stream.name, "pkg:rpm/redhat/grafana@1.0-1.hum1")]}
        ),
    )

    stats = sync_hummingbird_affects(str(flaw.uuid))

    affect = flaw.affects.get()
    assert stats["created"] == 1
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NO_MATCH.value
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.resolution == Affect.AffectResolution.DELEGATED
    assert "no_match" in affect.affectedness_explanation
    assert "tracker" in affect.affectedness_explanation
    assert not (
        WorkflowLabel.objects.filter(flaw=flaw).exclude(name="review-needed").exists()
    )


@pytest.mark.parametrize(
    "status",
    [
        "affected",
        "no_match",
        "no_range",
        "no_version",
        "unknown",
    ],
)
@pytest.mark.parametrize("module_key", ["HUM", "OTHER", None])
def test_hummingbird_sync_resolves_other_non_negative_osv_statuses(
    monkeypatch, ace_enabled, mock_querier, result, status, module_key
):
    from apps.ace.tasks import sync_hummingbird_affects

    # resolve the parametrized status value through the (stub) enum
    status = StubOsvStatus(status)
    if module_key:
        module = PsModuleFactory(name="hummingbird-1", bts_key=module_key)
        PsUpdateStreamFactory(name="hummingbird-1", ps_module=module)
    flaw = FlawFactory(components=["grafana"])

    def unexpected(*args, **kwargs):
        pytest.fail("Hummingbird must not use the generic affect resolver")

    monkeypatch.setattr(Affect, "auto_resolve", unexpected)
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier(
            {"grafana": [result("hummingbird-1", "pkg:rpm/redhat/grafana@1.0")]}
        ),
    )
    monkeypatch.setattr(
        "apps.ace.tasks._osv_version_status",
        lambda *args, **kwargs: (status, "", "", {}),
    )

    sync_hummingbird_affects(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.assist_meta["osv_status"] == status.value
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.resolution == Affect.AffectResolution.DELEGATED
    assert status.value in affect.affectedness_explanation
    assert "tracker" in affect.affectedness_explanation
    assert not WorkflowLabel.objects.filter(flaw=flaw).exists()


def test_hummingbird_rpm_build_below_introduction_is_affected(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_curl_linux
):
    """The RPM upper-bound policy reaches Hummingbird ranging, but
    not its resolution policy — a below-introduction RPM build stops being
    NOTAFFECTED and falls back to AFFECTED/DELEGATED as usual."""
    from apps.ace.tasks import sync_hummingbird_affects

    module = PsModuleFactory(name="hummingbird-1", bts_key="HUM")
    stream = PsUpdateStreamFactory(
        name="hummingbird-1", ps_module=module, default_to_ps_module=module
    )
    flaw = FlawFactory(components=["curl"], workflow_state="NEW")
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)

    purl = "pkg:rpm/redhat/curl@7.61.1-1.hum1?arch=src"
    _script_own_rpm_row(
        ace_enabled,
        purl,
        raw_version="7.61.1-1.hum1",
        upstream_version="7.61.1",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.AFFECTED,
    )
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result(stream.name, purl)]}),
    )

    sync_hummingbird_affects(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.resolution == Affect.AffectResolution.DELEGATED
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"
    assert not WorkflowLabel.objects.filter(flaw=flaw).exists()


def test_hummingbird_rpm_build_without_fix_boundary_stays_delegated(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_curl_linux_open_ended
):
    """An inconclusive RPM verdict (no fix boundary) must keep Hummingbird's
    AFFECTED/DELEGATED fallback, never degrade to NEW."""
    from apps.ace.tasks import sync_hummingbird_affects

    module = PsModuleFactory(name="hummingbird-1", bts_key="HUM")
    stream = PsUpdateStreamFactory(
        name="hummingbird-1", ps_module=module, default_to_ps_module=module
    )
    flaw = FlawFactory(components=["curl"], workflow_state="NEW")
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux_open_ended)

    purl = "pkg:rpm/redhat/curl@7.61.1-1.hum1?arch=src"
    ace_enabled.set_verdict(purl, StubOsvStatus.NOT_AFFECTED, "7.61.1")
    ace_enabled.set_candidates(purl, [("7.61.1-1.hum1", "rpm", "purl")])
    ace_enabled.set_extraction("7.61.1-1.hum1", "rpm", "7.61.1")
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"curl": [result(stream.name, purl)]}),
    )

    sync_hummingbird_affects(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.assist_meta["osv_status"] == "unknown"
    assert affect.assist_meta["rpm_upper_bound_skipped"] == "no_fix_boundary"
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.resolution == Affect.AffectResolution.DELEGATED
    assert not WorkflowLabel.objects.filter(flaw=flaw).exists()


def test_hummingbird_sync_no_workflow_gate(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """
    Hummingbird task runs for flaws in any workflow state, including NEW and DONE.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    # NEW state flaw (would be rejected by ACE)
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW"
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    stats = sync_hummingbird_affects(str(flaw.uuid))

    assert stats["created"] == len(urllib3_results)
    assert flaw.affects.count() == len(urllib3_results)


def test_hummingbird_sync_sets_flaw_assist_meta(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """
    Hummingbird logs its query and trigger on the flaw under its own key,
    without touching entries written by other workflows.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    Flaw.objects.filter(uuid=flaw.uuid).update(assist_meta={"ace": {"trigger": "kept"}})
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )
    sync_hummingbird_affects(str(flaw.uuid), trigger="first trigger")
    sync_hummingbird_affects(str(flaw.uuid), trigger="second trigger")
    flaw.refresh_from_db()
    assert flaw.assist_meta["ace"] == {"trigger": "kept"}
    hb_meta = flaw.assist_meta["hummingbird"]
    assert hb_meta["trigger"] == "second trigger"
    assert len(hb_meta["queries"]) == 1
    assert "urllib3" in hb_meta["queries"][0]["tool_input"]


def test_hummingbird_sync_skips_blocklisted_component(
    monkeypatch, ace_enabled, mock_querier
):
    """
    Hummingbird skips blocklisted components but continues processing others.
    """
    from apps.ace.tasks import sync_hummingbird_affects
    from collectors.component_mapping.models import BlocklistEntry

    BlocklistEntry.objects.create(
        name="badcomponent", reason="Known false positive generator"
    )

    flaw = FlawFactory(
        components=["badcomponent", "urllib3"],
        workflow_name="DEFAULT",
        workflow_state="NEW",
    )

    urllib3_results = [
        SimpleNamespace(
            ps_update_stream="hummingbird-1",
            purls=["pkg:oci/python3.11?repository_url=registry.redhat.io/python3.11"],
        )
    ]

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        mock_querier({"urllib3": urllib3_results, "badcomponent": []}),
    )

    stats = sync_hummingbird_affects(str(flaw.uuid))

    assert stats["blocklisted"] == 1
    assert stats["created"] == 1
    # Only urllib3 affects created, badcomponent was skipped
    assert flaw.affects.count() == 1


def test_hummingbird_sync_no_labels_applied(
    monkeypatch, ace_enabled, mock_querier, result, upstream_purls_openssl_rpm
):
    """
    Hummingbird task never applies labels, even for components that would
    normally trigger manual-triage (e.g., NO_VERSION case) in ACE.
    """
    from types import SimpleNamespace

    from apps.ace.tasks import sync_hummingbird_affects
    from osidb.models.flaw.label import WorkflowLabel

    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    # Add OSV range data so version checking happens
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    # Container purl with no version (triggers NO_VERSION -> manual-triage in ACE)
    container_dep = SimpleNamespace(version=None, name="openssl", ecosystem="rpm")
    container_src = SimpleNamespace(dependencies=[container_dep])
    no_version_result = result(
        "hummingbird-1",
        "pkg:oci/python-openssl?repository_url=registry.redhat.io/python-openssl",
        sources=[container_src],
    )
    ace_enabled.set_verdict(
        "pkg:oci/python-openssl?repository_url=registry.redhat.io/python-openssl",
        StubOsvStatus.NO_VERSION,
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": [no_version_result]})
    )

    sync_hummingbird_affects(str(flaw.uuid))

    # No labels should be applied, even though this is a NO_VERSION case
    assert WorkflowLabel.objects.filter(flaw=flaw).count() == 0
    # Affect should still be created
    assert flaw.affects.count() == 1


def test_hummingbird_sync_queries_only_hummingbird_modules(
    monkeypatch, ace_enabled, urllib3_results
):
    """
    Hummingbird task queries only hummingbird ps_modules (filter, not exclude).
    """
    from apps.ace.tasks import sync_hummingbird_affects

    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW"
    )

    filter_calls = []

    def _search(terms, **kwargs):
        qs = MagicMock()

        def _filter(products=None, **fkwargs):
            if products is not None:
                filter_calls.append(("filter", products))
            filtered_qs = MagicMock()
            filtered_qs.all.return_value = urllib3_results
            return filtered_qs

        qs.filter = _filter
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_hummingbird_affects(str(flaw.uuid))

    # Should have called filter(products=["hummingbird-1"])
    assert ("filter", ["hummingbird-1"]) in filter_calls


@pytest.mark.enable_signals
def test_hummingbird_sync_still_applies_version_checking(
    monkeypatch, ace_enabled, upstream_purls_openssl_rpm
):
    """
    Hummingbird task still applies OSV version range checking to mark
    NOTAFFECTED affects.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    module = PsModuleFactory(name="hummingbird-1", bts_key="HUM")
    PsUpdateStreamFactory(name="hummingbird-1", ps_module=module)
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)

    # OSV fixed at 3.0.9, so 3.0.10 is not affected
    # Use a version outside the range to test NOTAFFECTED creation
    openssl_results = [
        SimpleNamespace(
            ps_update_stream="hummingbird-1",
            purls=["pkg:rpm/redhat/openssl@3.0.10-1.hum1?arch=src"],
        ),
    ]
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.10-1.hum1?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.10",
    )

    def _search(terms, **kwargs):
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = openssl_results
        filtered_qs.exclude.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    stats = sync_hummingbird_affects(str(flaw.uuid))

    # Version 3.0.10 is >= 3.0.9 (fixed version), so it should be NOTAFFECTED
    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 1

    affect = flaw.affects.first()
    assert affect.ps_component == "openssl"
    assert affect.ps_update_stream == "hummingbird-1"
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.not_affected_justification == "Vulnerable Code not Present"
    assert "OSV" in affect.affectedness_explanation
    assert "not present" in affect.affectedness_explanation
    assert "3.0.10" in str(affect.purl)


def test_hummingbird_sync_still_resolves_components(
    monkeypatch, ace_enabled, mock_querier
):
    """
    Hummingbird task still uses _resolve_component() for accurate querying.
    """
    from apps.ace.tasks import sync_hummingbird_affects
    from collectors.component_mapping.models import ComponentMapEntry

    # Create a mapping for "python urllib3" -> "urllib3"
    ComponentMapEntry.objects.create(name="python urllib3", upstream_packages="urllib3")

    flaw = FlawFactory(
        components=["python urllib3"],  # Space in component name
        workflow_name="DEFAULT",
        workflow_state="NEW",
    )

    query_terms = []

    def _search(terms, **kwargs):
        query_terms.append(terms[0])
        qs = MagicMock()
        qs.filter.return_value.all.return_value = []
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    sync_hummingbird_affects(str(flaw.uuid))

    # Should query for "urllib3" (resolved), not "python urllib3" or "python-urllib3"
    assert "urllib3" in query_terms


def test_hummingbird_sync_idempotent(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """
    Running hummingbird sync twice does not duplicate affects.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW"
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )

    # First run
    stats1 = sync_hummingbird_affects(str(flaw.uuid))
    assert stats1["created"] == len(urllib3_results)
    assert flaw.affects.count() == len(urllib3_results)

    # Second run
    stats2 = sync_hummingbird_affects(str(flaw.uuid))
    assert stats2["created"] == 0
    assert stats2["skipped_existing"] == len(urllib3_results)
    assert flaw.affects.count() == len(urllib3_results)


def test_ace_sync_excludes_hummingbird_modules(
    monkeypatch, ace_enabled, result, mock_querier
):
    """
    ACE task uses exclude filter to prevent creating hummingbird affects.
    The query returns both hummingbird and RHEL results, but only RHEL affects
    are created due to the exclusion.
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    # Mock results: one hummingbird, one RHEL
    all_results = [
        result("hummingbird-1", "pkg:rpm/redhat/openssl@3.0.8-1.hum1?arch=src"),
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src"),
    ]

    # After exclusion, only RHEL result remains
    excluded_results = [all_results[1]]

    exclude_called = []

    def _search(terms, **kwargs):
        qs = MagicMock()
        filtered_qs = MagicMock()

        def _exclude(products=None, **ekwargs):
            if products is not None:
                exclude_called.append(products)
            final_qs = MagicMock()
            final_qs.all.return_value = excluded_results
            return final_qs

        filtered_qs.exclude = _exclude
        filtered_qs.all.return_value = all_results
        qs.filter.return_value = filtered_qs
        return qs

    mock_nq = MagicMock()
    mock_nq.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", mock_nq)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    # Should have called exclude with hummingbird-1
    assert ["hummingbird-1"] in exclude_called

    # Only the RHEL affect should be created, hummingbird affect excluded
    assert stats["created"] == 1
    assert flaw.affects.count() == 1
    affect = flaw.affects.first()
    assert affect.ps_update_stream == "rhel-9.8.z"
    assert "hummingbird" not in affect.ps_update_stream


def test_ace_assist_meta_records_exclusion(
    monkeypatch, ace_enabled, result, mock_querier
):
    """
    The flaw-level assist_meta["ace"] query must record the exclude clause
    when exclude_products is non-empty.
    """
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src"),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    flaw.refresh_from_db()
    tool_input = flaw.assist_meta["ace"]["queries"][0]["tool_input"]

    # Should include the exclude clause
    assert ".exclude(products=['hummingbird-1'])" in tool_input
    # Full query should be visible
    assert "NewtopiaQuerier().search(" in tool_input
    assert ".filter(products=" in tool_input


# ============================================================================
# Hummingbird signal handler tests
# ============================================================================


@pytest.mark.enable_signals
def test_hummingbird_signal_fires_regardless_of_workflow_state(
    monkeypatch, signal_ace_enabled
):
    """
    Hummingbird signal handler fires for any workflow state (including NEW, DONE).
    """
    calls = _count_enqueues(monkeypatch)

    # NEW state flaw (would NOT trigger ACE)
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW"
    )

    # Should have triggered hummingbird on creation
    assert len(calls) == 1

    # Changing components in NEW state should also trigger
    flaw.components = ["urllib3", "openssl"]
    flaw.save()

    assert len(calls) == 2


@pytest.mark.enable_signals
def test_hummingbird_signal_fires_for_manual_workflow(monkeypatch, signal_ace_enabled):
    """
    Hummingbird signal handler fires for MANUAL workflow (ACE would not).
    """
    calls = _count_enqueues(monkeypatch)

    FlawFactory(components=["urllib3"], workflow_name="MANUAL", workflow_state="TRIAGE")

    # Should have triggered hummingbird on creation
    assert len(calls) == 1


@pytest.mark.enable_signals
def test_hummingbird_signal_fires_on_flaw_creation_with_components(
    monkeypatch, signal_ace_enabled
):
    """
    Hummingbird signal handler fires when a flaw is created with components.
    """
    calls = _count_enqueues(monkeypatch)

    FlawFactory(components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW")

    assert len(calls) == 1


@pytest.mark.enable_signals
def test_hummingbird_signal_no_fire_without_component_change(
    monkeypatch, signal_ace_enabled
):
    """
    Hummingbird signal handler does not fire when components don't change.
    """
    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW"
    )
    calls = _count_enqueues(monkeypatch)

    # Save without changing components
    flaw.title = "Updated title"
    flaw.save()

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_hummingbird_signal_no_fire_on_component_reorder(
    monkeypatch, signal_ace_enabled
):
    """
    Hummingbird signal handler does not fire when components are reordered without actual change.
    Regression test: ensures set comparison is used instead of list comparison.
    """
    flaw = FlawFactory(
        components=["openssl", "curl", "python"],
        workflow_name="DEFAULT",
        workflow_state="NEW",
    )
    calls = _count_enqueues(monkeypatch)

    # Reorder components without adding/removing any
    flaw.components = ["python", "openssl", "curl"]
    flaw.save()

    # Should not fire because the set of components hasn't changed
    assert len(calls) == 0


@pytest.mark.enable_signals
def test_hummingbird_signal_no_fire_when_feature_disabled(monkeypatch):
    """
    Hummingbird signal handler does not fire when auto_create is False.
    """

    class DisabledSettings:
        auto_create = False

    monkeypatch.setattr("apps.ace.signals.AffectSettings", DisabledSettings)
    calls = _count_enqueues(monkeypatch)

    FlawFactory(components=["urllib3"], workflow_name="DEFAULT", workflow_state="NEW")

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_hummingbird_signal_no_fire_for_empty_components(
    monkeypatch, signal_ace_enabled
):
    """
    Hummingbird signal handler does not fire when components are empty.
    """
    calls = _count_enqueues(monkeypatch)

    FlawFactory(components=[], workflow_name="DEFAULT", workflow_state="NEW")

    assert len(calls) == 0


@pytest.mark.enable_signals
def test_both_signals_fire_for_eligible_flaw(monkeypatch, signal_ace_enabled):
    """
    Component changes enqueue hummingbird on create and on edit.
    They do not enqueue ACE.
    """
    calls = _count_enqueues(monkeypatch)

    flaw = FlawFactory(
        components=["urllib3"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )

    # Hummingbird fires on creation (1 call)
    assert len(calls) == 1

    # Component edits enqueue hummingbird only
    flaw.components = ["urllib3", "openssl"]
    flaw.save()

    assert len(calls) == 2
    assert all("hummingbird" in fn.__qualname__ for fn in calls)


# ── aegis_meta._downstream catalog ───────────────────────────────────────────


def _downstream_meta(records, *, ranges=None, older=None, skipped=False):
    """Build an aegis_meta dict with a latest _downstream catalog entry."""
    entries = []
    if older is not None:
        entries.append(
            {
                "timestamp": "2020-01-01T00:00:00+00:00",
                "type": "AI-Bot",
                "value": older,
            }
        )
    latest = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "type": "AI-Bot-Skipped" if skipped else "AI-Bot",
    }
    if not skipped:
        latest["value"] = records
        if ranges is not None:
            latest["ranges"] = ranges
    entries.append(latest)
    return {"_downstream": entries}


def _recording_querier(results_by_name, search_calls, filter_calls):
    def _search(terms, **kwargs):
        search_calls.append((list(terms), kwargs))
        qs = MagicMock()

        def _filter(**fkwargs):
            filter_calls.append(fkwargs)
            return qs

        qs.filter.side_effect = _filter
        qs.exclude.return_value = qs
        qs.all.return_value = results_by_name.get(terms[0], [])
        return qs

    querier = MagicMock()
    querier.return_value.search.side_effect = _search
    return querier


def _catalog_hit(
    stream,
    purl,
    *,
    source_component,
    downstream_name=None,
    downstream_query="build_type:rpm",
    build_name=None,
    sources=None,
):
    name = downstream_name or source_component
    return SimpleNamespace(
        ps_update_stream=stream,
        purls=[purl],
        build_nvr=f"{build_name or name}-1",
        build_name=build_name or name,
        ps_module="rhel-9",
        source_component=source_component,
        downstream_name=name,
        downstream_query=downstream_query,
        sources=sources,
    )


def _catalog_query_error(
    *,
    source_component="openssl",
    downstream_name="openssl",
    downstream_query="build_type:rpm",
    query_error="bomq failed",
):
    return SimpleNamespace(
        source_component=source_component,
        downstream_name=downstream_name,
        downstream_query=downstream_query,
        query_error=query_error,
        ps_update_stream=None,
        purls=[],
        build_nvr=None,
        build_name=None,
    )


def _patch_catalog(monkeypatch, hits, *, enabled_impacts=("IMPORTANT",)):
    """Mock NewtopiaQuerier.search_from_downstream_catalog and return call log.

    Also enables catalog impacts (default setting is ``[]``). Pass
    ``enabled_impacts`` when the flaw under test is not Important.
    """
    monkeypatch.setenv(
        "OSIDB_AFFECTS_DOWNSTREAM_CATALOG_ENABLED_IMPACTS",
        json.dumps(list(enabled_impacts)),
    )
    calls = []
    querier = MagicMock()

    def _search(catalog, *, products=None, exclude_products=None):
        calls.append(
            {
                "catalog": catalog,
                "products": products,
                "exclude_products": exclude_products,
            }
        )
        return list(hits) if callable(hits) is False else hits(catalog)

    querier.return_value.search_from_downstream_catalog.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", querier)
    return calls, querier


_OPENSSL_RANGE = {
    "source_component": "openssl",
    "ranges": [
        {
            "type": "ECOSYSTEM",
            "events": [{"introduced": "0"}, {"fixed": "3.0.9"}],
        }
    ],
}


def test_latest_downstream_entry_uses_only_the_last_entry():
    """Only the newest non-skipped _downstream value and ranges are returned."""
    from apps.ace.tasks import _latest_downstream_entry

    meta = _downstream_meta(
        [{"name": "openssl", "build_type": "rpm", "source_component": "openssl"}],
        ranges=[_OPENSSL_RANGE],
        older=[{"name": "curl", "build_type": "rpm", "source_component": "curl"}],
    )
    assert _latest_downstream_entry(meta) == (
        [{"name": "openssl", "build_type": "rpm", "source_component": "openssl"}],
        [_OPENSSL_RANGE],
    )
    assert _latest_downstream_entry({"_ecosystems": []}) is None
    assert (
        _latest_downstream_entry(
            _downstream_meta(
                [],
                older=[{"name": "curl", "build_type": "rpm"}],
                skipped=True,
            )
        )
        is None
    )
    assert _latest_downstream_entry(
        {"_downstream": [{"type": "AI-Bot", "value": []}]}
    ) == ([], [])


def test_sync_without_downstream_keeps_component_search(
    monkeypatch, ace_enabled, result
):
    """Without a catalog, ACE still searches Flaw.components."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta={"processed": True},
    )
    search_calls = []
    filter_calls = []
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        _recording_querier(
            {
                "openssl": [
                    result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.7?arch=src")
                ]
            },
            search_calls,
            filter_calls,
        ),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert search_calls[0][0] == ["openssl"]
    assert search_calls[0][1]["builds_only"] is False
    assert "deps_only" not in search_calls[0][1]


def test_sync_skipped_downstream_entry_keeps_component_search(
    monkeypatch, ace_enabled, result
):
    """A skipped latest catalog entry falls back to component search."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [],
            older=[{"name": "jbcs-httpd24-openssl", "build_type": "rpm"}],
            skipped=True,
        ),
    )
    search_calls = []
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        _recording_querier(
            {
                "openssl": [
                    result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.7?arch=src")
                ]
            },
            search_calls,
            [],
        ),
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert search_calls[0][0] == ["openssl"]
    assert search_calls[0][1]["builds_only"] is False


def test_sync_downstream_catalog_calls_porcelain(monkeypatch, ace_enabled):
    """Catalog path calls search_from_downstream_catalog with product filters."""
    catalog = [
        {
            "name": "openssl",
            "build_type": "rpm",
            "source_component": "openssl",
        },
        {
            "name": "jbcs-httpd24-openssl",
            "build_type": "rpm",
            "source_component": "openssl",
        },
    ]
    flaw = FlawFactory(
        components=["openssl", "curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(catalog, ranges=[_OPENSSL_RANGE]),
    )
    monkeypatch.setenv("OSIDB_AFFECTS_AUTO_CREATE_PS_MODULES", '["rhel-9"]')
    hits = [
        _catalog_hit(
            "rhel-9.8.z",
            "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
            source_component="openssl",
            downstream_name="openssl",
        ),
        _catalog_hit(
            "rhel-9.8.z",
            "pkg:rpm/redhat/jbcs-httpd24-openssl@3.1.0-1.el9?arch=src",
            source_component="openssl",
            downstream_name="jbcs-httpd24-openssl",
        ),
    ]
    calls, querier = _patch_catalog(monkeypatch, hits)
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.9",
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/jbcs-httpd24-openssl@3.1.0-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.1.0",
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    # Each hit must be handed to the engine under the component names that
    # identify it on the row: the shared source component plus the entry's
    # downstream package name.
    components_seen = [e.component for e in ace_enabled.evaluators]
    assert ["openssl"] in components_seen
    assert ["openssl", "jbcs-httpd24-openssl"] in components_seen

    assert len(calls) == 1
    assert calls[0]["catalog"] == catalog
    assert calls[0]["products"] == ["rhel-9"]
    assert calls[0]["exclude_products"] == ["hummingbird-1"]
    querier.return_value.search.assert_not_called()
    assert stats["created"] == 2
    assert stats["marked_notaffected"] == 2
    jbcs = flaw.affects.get(ps_component="jbcs-httpd24-openssl")
    assert jbcs.assist_meta["downstream_query"] == "build_type:rpm"
    assert jbcs.assist_meta["downstream_name"] == "jbcs-httpd24-openssl"
    assert jbcs.assist_meta["osv_status"] == StubOsvStatus.NOT_AFFECTED.value


def test_sync_downstream_catalog_skips_component_search(monkeypatch, ace_enabled):
    """A usable catalog must not also walk Flaw.components."""
    flaw = FlawFactory(
        components=["openssl", "curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    calls, querier = _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7?arch=src", StubOsvStatus.AFFECTED, "3.0.7"
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(calls) == 1
    querier.return_value.search.assert_not_called()


def test_sync_empty_downstream_catalog_creates_no_component_affects(
    monkeypatch, ace_enabled
):
    """An empty catalog creates no component-search affects."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta={"_downstream": [{"type": "AI-Bot", "value": []}]},
    )
    calls, querier = _patch_catalog(monkeypatch, [])

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 0
    assert flaw.affects.count() == 0
    assert calls == [
        {
            "catalog": [],
            "products": [],
            "exclude_products": ["hummingbird-1"],
        }
    ]
    querier.return_value.search.assert_not_called()


def test_sync_downstream_shared_source_component_uses_same_range(
    monkeypatch, ace_enabled
):
    """Several catalog names that share source_component use that range."""
    catalog = [
        {
            "name": "go.mongodb.org/mongo-driver/v2",
            "ecosystem": "golang",
            "source_component": "mongo-driver",
        },
        {
            "name": "golang-github-mongodb-mongo-driver",
            "build_type": "rpm",
            "source_component": "mongo-driver",
        },
    ]
    ranges = [
        {
            "source_component": "mongo-driver",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.3.0"}],
                }
            ],
        }
    ]
    flaw = FlawFactory(
        components=["mongo-driver"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(catalog, ranges=ranges),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:golang/go.mongodb.org/mongo-driver/v2@3.3.0",
                source_component="mongo-driver",
                downstream_name="go.mongodb.org/mongo-driver/v2",
                downstream_query="ecosystem:golang",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/golang-github-mongodb-mongo-driver@3.4.0-1.el9?arch=src",
                source_component="mongo-driver",
                downstream_name="golang-github-mongodb-mongo-driver",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:golang/go.mongodb.org/mongo-driver/v2@3.3.0",
        StubOsvStatus.NOT_AFFECTED,
        "3.3.0",
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/golang-github-mongodb-mongo-driver@3.4.0-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.4.0",
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    # Both downstream names identify the shared source component on their
    # rows and must be handed to the engine as such.
    components_seen = [e.component for e in ace_enabled.evaluators]
    assert ["mongo-driver", "go.mongodb.org/mongo-driver/v2"] in components_seen
    assert ["mongo-driver", "golang-github-mongodb-mongo-driver"] in components_seen

    assert stats["created"] == 2
    assert stats["marked_notaffected"] == 2
    for affect in flaw.affects.all():
        assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
        assert affect.assist_meta["osv_status"] == StubOsvStatus.NOT_AFFECTED.value


def test_sync_downstream_in_range_calls_auto_resolve(monkeypatch, ace_enabled):
    """OSV UpstreamData wins over a conflicting sibling extract."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    # Sibling claims fixed 3.0.9 (would be AFFECTED for 3.0.7); OSV fixed 0.0.1
    # makes the same build NOTAFFECTED.
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "name": "openssl",
                "purl": "pkg:generic/openssl",
                "ecosystem": "generic",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "0.0.1"}],
                    }
                ],
                "versions": [],
            }
        ],
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.7",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NOT_AFFECTED.value
    assert affect.assist_meta["range_source"] == "osv"
    assert affect.assist_meta["osv_version_checked"] == "3.0.7"


def test_sync_downstream_osv_short_seed_go_major(monkeypatch, ace_enabled):
    """Short seed matches a Go /vN OSV module with an empty sibling list."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["chi"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "github.com/go-chi/chi",
                    "build_type": "go",
                    "source_component": "chi",
                }
            ],
            ranges=[],
        ),
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "name": "github.com/go-chi/chi/v5",
                "purl": "pkg:golang/github.com/go-chi/chi/v5",
                "ecosystem": "Go",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "5.2.2"}],
                    }
                ],
                "versions": [],
            }
        ],
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:golang/github.com/go-chi/chi@v5.2.0",
                source_component="chi",
                downstream_name="github.com/go-chi/chi",
                downstream_query="build_type:go",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:golang/github.com/go-chi/chi@v5.2.0", StubOsvStatus.AFFECTED, "5.2.0"
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    (evaluator,) = ace_enabled.evaluators
    assert evaluator.component == ["chi", "github.com/go-chi/chi", "v5"]
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["range_source"] == "osv"
    assert affect.assist_meta["osv_status"] == StubOsvStatus.AFFECTED.value


def test_sync_downstream_cveorg_wins_over_sibling(monkeypatch, ace_enabled):
    """Stored CVE.org ranges win when OSV has no usable range."""
    from osidb.models.flaw.upstream import UpstreamData

    PsUpdateStreamFactory(name="rhel-9.8.z")
    sibling = {
        "source_component": "openssl",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
            }
        ],
    }
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[sibling],
        ),
    )
    UpstreamDataFactory(
        flaw=flaw,
        source=UpstreamData.Source.CVEORG,
        upstream_purls=[
            {
                "name": "openssl",
                "product": "",
                "ecosystem": "generic",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "3.0.9"},
                        ],
                    }
                ],
                "versions": [],
            }
        ],
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["range_source"] == "cveorg"
    assert affect.assist_meta["osv_range_used"] == "< 3.0.9"


def test_sync_downstream_sibling_when_no_upstream_ranges(monkeypatch, ace_enabled):
    """No OSV/CVEORG row uses the description-extract sibling."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    seen = []
    real = Affect.auto_resolve

    def _spy(self, *args, **kwargs):
        seen.append(self.ps_update_stream)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Affect, "auto_resolve", _spy)
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert seen == ["rhel-9.8.z"]
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["range_source"] == "sibling"
    assert affect.assist_meta["osv_version_checked"] == "3.0.7"


def test_sync_downstream_osv_no_version_does_not_fall_through(monkeypatch, ace_enabled):
    """NO_VERSION from a usable OSV range stops before the sibling.

    The hit is a container build that carries no version of the component at
    all, so no comparable version can be selected.
    """
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "name": "openssl",
                "purl": "pkg:generic/openssl",
                "ecosystem": "generic",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "3.0.9"}],
                    }
                ],
                "versions": [],
            }
        ],
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
                source_component="openssl",
                build_name="openssl-container",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        StubOsvStatus.NO_VERSION,
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NO_VERSION.value
    assert affect.assist_meta["range_source"] == "osv"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_out_of_range_notaffected(monkeypatch, ace_enabled):
    """Out-of-range catalog hits become NOTAFFECTED."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.9",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert (
        affect.not_affected_justification
        == NotAffectedJustification.VULN_CODE_NOT_PRESENT
    )
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NOT_AFFECTED.value


def test_sync_downstream_versions_list_membership(monkeypatch, ace_enabled):
    """versions sibling uses membership instead of range comparison."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    ranges = [{"source_component": "leftpad", "versions": ["1.2.3", "1.2.4"]}]
    flaw = FlawFactory(
        components=["leftpad"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "leftpad",
                    "ecosystem": "npm",
                    "source_component": "leftpad",
                }
            ],
            ranges=ranges,
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:npm/leftpad@1.2.3",
                source_component="leftpad",
                downstream_query="ecosystem:npm",
            ),
            _catalog_hit(
                "rhel-9.9.z",
                "pkg:npm/leftpad@9.9.9",
                source_component="leftpad",
                downstream_query="ecosystem:npm",
            ),
        ],
    )
    ace_enabled.set_candidates("pkg:npm/leftpad@1.2.3", [("1.2.3", "npm")])
    ace_enabled.set_candidates("pkg:npm/leftpad@9.9.9", [("9.9.9", "npm")])

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 2
    in_list = flaw.affects.get(ps_update_stream="rhel-9.8.z")
    out_list = flaw.affects.get(ps_update_stream="rhel-9.9.z")
    assert in_list.affectedness == Affect.AffectAffectedness.AFFECTED
    assert in_list.assist_meta["osv_versions"] == ["1.2.3", "1.2.4"]
    assert out_list.affectedness == Affect.AffectAffectedness.NOTAFFECTED


def test_sync_downstream_versions_list_dep_copy_keeps_upstream_prerelease(
    monkeypatch, ace_enabled
):
    """Sibling versions keep dashed prereleases; rpm override applies only to
    the embedded copy's version, and — the copy being an RPM version of the
    component — absence from the list cannot rule it out, so the membership
    miss is inconclusive instead of NOTAFFECTED."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    ranges = [{"source_component": "leftpad", "versions": ["1.0.0-beta1"]}]
    flaw = FlawFactory(
        components=["leftpad"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "leftpad",
                    "build_type": "rpm",
                    "source_component": "leftpad",
                }
            ],
            ranges=ranges,
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:oci/leftpad-container?repository_url=registry.redhat.io/leftpad",
                source_component="leftpad",
                build_name="leftpad-container",
                sources=[
                    SimpleNamespace(
                        dependencies=[
                            SimpleNamespace(
                                version="1.0.0-1.el9.x86_64",
                                name="leftpad",
                                ecosystem="rpm",
                            )
                        ]
                    )
                ],
            )
        ],
    )
    # Only the embedded rpm copy is a candidate; the engine normalizes it to
    # the upstream "1.0.0" (epoch/release stripped) while the sibling list
    # keeps its dashed prerelease. The rpm mapping for the prerelease guards
    # the ACE side: if the rpm override were wrongly applied to sibling
    # versions too, "1.0.0-beta1" would collapse to "1.0.0", match, and flip
    # the verdict to AFFECTED.
    ace_enabled.set_candidates(
        "pkg:oci/leftpad-container?repository_url=registry.redhat.io/leftpad",
        [("1.0.0-1.el9.x86_64", "rpm", "dependency")],
    )
    ace_enabled.set_extraction("1.0.0-1.el9.x86_64", "rpm", "1.0.0")
    ace_enabled.set_extraction("1.0.0-beta1", "rpm", "1.0.0")

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_versions"] == ["1.0.0-beta1"]
    assert affect.assist_meta["osv_version_checked"] is None
    assert affect.assist_meta["rpm_upper_bound_skipped"] == "no_fix_boundary"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_versions_list_rpm_hit_not_in_list_requires_triage(
    monkeypatch, ace_enabled
):
    """An explicit versions list identifies no first-fixed
    version, so a direct RPM hit absent from it must not be NOTAFFECTED."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    ranges = [{"source_component": "leftpad", "versions": ["1.2.3"]}]
    flaw = FlawFactory(
        components=["leftpad"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "leftpad",
                    "build_type": "rpm",
                    "source_component": "leftpad",
                }
            ],
            ranges=ranges,
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/leftpad@9.9.9-1.el9?arch=src",
                source_component="leftpad",
            )
        ],
    )
    # The engine identifies the row as the component's own RPM build.
    ace_enabled.set_candidates(
        "pkg:rpm/redhat/leftpad@9.9.9-1.el9?arch=src", [("9.9.9-1.el9", "rpm", "purl")]
    )
    ace_enabled.set_extraction("9.9.9-1.el9", "rpm", "9.9.9")

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert not affect.not_affected_justification
    assert affect.assist_meta["osv_status"] == "unknown"
    assert affect.assist_meta["osv_version_checked"] is None
    assert affect.assist_meta["rpm_upper_bound_skipped"] == "no_fix_boundary"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_osv_range_rpm_hit_below_introduction_is_affected(
    monkeypatch, ace_enabled, upstream_purls_curl_linux
):
    """Through the downstream catalog: the stored OSV range clears
    an RPM build on the untrusted lower bound, the catalog must not — the
    upper-bound verdict decides."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "curl",
                    "build_type": "rpm",
                    "source_component": "curl",
                }
            ],
            ranges=[],
        ),
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/curl@7.61.1-14.el9_2?arch=src",
                source_component="curl",
            )
        ],
    )
    _script_own_rpm_row(
        ace_enabled,
        "pkg:rpm/redhat/curl@7.61.1-14.el9_2?arch=src",
        raw_version="7.61.1-14.el9_2",
        upstream_version="7.61.1",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.AFFECTED,
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["range_source"] == "osv"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


def test_sync_downstream_sibling_range_rpm_hit_below_introduction_is_affected(
    monkeypatch, ace_enabled
):
    """With sibling description-extract ranges: the same
    upper-bound rule applies once an OSV/CVE.org range was not matched."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "curl",
                    "build_type": "rpm",
                    "source_component": "curl",
                }
            ],
            ranges=[
                {
                    "source_component": "curl",
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [
                                {"introduced": "7.75.0"},
                                {"fixed": "8.22.0"},
                            ],
                        }
                    ],
                }
            ],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/curl@7.61.1-14.el9_2?arch=src",
                source_component="curl",
            )
        ],
    )
    _script_own_rpm_row(
        ace_enabled,
        "pkg:rpm/redhat/curl@7.61.1-14.el9_2?arch=src",
        raw_version="7.61.1-14.el9_2",
        upstream_version="7.61.1",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.AFFECTED,
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["range_source"] == "sibling"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


def test_sync_downstream_group_below_bound_rpm_beats_above_fix_notaffected(
    monkeypatch, ace_enabled, upstream_purls_curl_linux
):
    """Share one affect key between an old RPM build below the fix boundary
    and a new build at the fix (e.g. before and after a rebase): the group
    must take the flipped AFFECTED verdict, not the above-fix NOTAFFECTED."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "curl",
                    "build_type": "rpm",
                    "source_component": "curl",
                }
            ],
            ranges=[],
        ),
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)
    old_purl = "pkg:rpm/redhat/curl@7.61.1-14.el9_2?arch=src"
    new_purl = "pkg:rpm/redhat/curl@8.22.0-1.el9?arch=src"
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                old_purl,
                source_component="curl",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                new_purl,
                source_component="curl",
            ),
        ],
    )
    _script_own_rpm_row(
        ace_enabled,
        old_purl,
        raw_version="7.61.1-14.el9_2",
        upstream_version="7.61.1",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.AFFECTED,
    )
    _script_own_rpm_row(
        ace_enabled,
        new_purl,
        raw_version="8.22.0-1.el9",
        upstream_version="8.22.0",
        full_range_status=StubOsvStatus.NOT_AFFECTED,
        upper_bound_status=StubOsvStatus.NOT_AFFECTED,
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == "affected"
    assert affect.assist_meta["osv_version_checked"] == "7.61.1"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


def test_sync_downstream_maven_keeps_pkg_info_ecosystem(monkeypatch, ace_enabled):
    """Non-rpm catalog hits use pkg_info.ecosystem, not empty-string RPM heuristics."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["jackson-core"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "com.fasterxml.jackson.core:jackson-core",
                    "ecosystem": "maven",
                    "source_component": "jackson-core",
                }
            ],
            ranges=[],
        ),
    )
    UpstreamDataFactory(
        flaw=flaw,
        upstream_purls=[
            {
                "name": "jackson-core",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
                "ecosystem": "Maven",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.2.3-4.el9"},
                        ],
                    }
                ],
                "versions": [],
            }
        ],
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:maven/com.fasterxml.jackson.core/jackson-core@1.2.3-4.el9",
                source_component="jackson-core",
                downstream_query="ecosystem:maven",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:maven/com.fasterxml.jackson.core/jackson-core@1.2.3-4.el9",
        StubOsvStatus.NOT_AFFECTED,
        "1.2.3-4.el9",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    # The engine's checked version is recorded verbatim, and the comparison
    # must run in the pkg_info ecosystem (maven), asserted below — not under
    # empty-ecosystem RPM heuristics that would strip "1.2.3-4.el9".
    assert affect.assist_meta["osv_version_checked"] == "1.2.3-4.el9"
    assert affect.assist_meta["range_source"] == "osv"
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    # The range must be handed to the engine in the pkg_info ecosystem.
    (evaluator,) = ace_enabled.evaluators
    assert evaluator.ecosystems == "maven"


def test_sync_downstream_combines_same_key_affected_wins(monkeypatch, ace_enabled):
    """Same stream/component builds combine; any in-range hit wins over NOTAFFECTED."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    catalog = [
        {
            "name": "openssl",
            "build_type": "rpm",
            "source_component": "openssl",
        }
    ]
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(catalog, ranges=[_OPENSSL_RANGE]),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
                source_component="openssl",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.9",
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == StubOsvStatus.AFFECTED.value
    assert affect.assist_meta["osv_version_checked"] == "3.0.7"


def test_sync_downstream_combines_same_key_reverse_order(monkeypatch, ace_enabled):
    """Affected wins regardless of hit order within the same affect key."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
                source_component="openssl",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.9",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_version_checked"] == "3.0.7"


def test_sync_downstream_combines_same_key_all_out_of_range(monkeypatch, ace_enabled):
    """Same-key builds that are all out of range save one NOTAFFECTED affect."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
                source_component="openssl",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.1.0-1.el9?arch=src",
                source_component="openssl",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.9",
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.1.0-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.1.0",
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED


def test_sync_downstream_chromium_keeps_legacy_fedora_all(
    monkeypatch, ace_enabled, chromium_streams
):
    """Chromium fedora-all stays on the legacy workflow; catalog skips that key."""
    from osidb.models.flaw.reference import FlawReference

    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["chromium"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        embargoed=False,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "chromium",
                    "build_type": "rpm",
                    "source_component": "chromium",
                },
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                },
            ],
            ranges=[
                {
                    "source_component": "chromium",
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                        }
                    ],
                },
                _OPENSSL_RANGE,
            ],
        ),
    )
    FlawReference(
        flaw=flaw,
        url="https://chromereleases.googleblog.com/2025/04/test.html",
        type=FlawReference.FlawReferenceType.EXTERNAL,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    ).save(raise_validation_error=False)
    monkeypatch.setattr(
        "apps.ace.tasks._parse_chrome_advisory",
        lambda url, cve: {
            "title": "chromium-browser: test",
            "cve_description": "test",
            "impact": "IMPORTANT",
        },
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "fedora-all",
                "pkg:rpm/fedora/chromium@99.0.0?arch=src",
                source_component="chromium",
                downstream_name="chromium",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    chromium = flaw.affects.get(ps_update_stream="fedora-all", ps_component="chromium")
    assert chromium.affectedness == Affect.AffectAffectedness.AFFECTED
    assert chromium.resolution == Affect.AffectResolution.DELEGATED
    assert chromium.assist_meta.get("workflow") == "chromium"
    assert "osv_status" not in chromium.assist_meta
    openssl = flaw.affects.get(ps_component="openssl")
    assert openssl.assist_meta["osv_status"] == StubOsvStatus.AFFECTED.value


def test_sync_downstream_chromium_cvss_used_for_catalog_auto_resolve(
    monkeypatch, ace_enabled, chromium_streams
):
    """Chromium advisory CVSS is visible when catalog affects auto_resolve."""
    from osidb.models.flaw.reference import FlawReference

    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["chromium"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.MODERATE,
        embargoed=False,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    FlawReference(
        flaw=flaw,
        url="https://chromereleases.googleblog.com/2025/04/test.html",
        type=FlawReference.FlawReferenceType.EXTERNAL,
        acl_read=flaw.acl_read,
        acl_write=flaw.acl_write,
    ).save(raise_validation_error=False)
    monkeypatch.setattr(
        "apps.ace.tasks._parse_chrome_advisory",
        lambda url, cve: {
            "title": "chromium-browser: test",
            "cve_description": "test",
            "impact": "IMPORTANT",
        },
    )
    high_cvss_at_catalog = []
    real_sync = __import__(
        "apps.ace.tasks", fromlist=["_sync_downstream_affects"]
    )._sync_downstream_affects

    def _spy_sync(flaw_arg, hits, ranges):
        high_cvss_at_catalog.append(flaw_arg.has_high_cvss_score)
        return real_sync(flaw_arg, hits, ranges)

    monkeypatch.setattr("apps.ace.tasks._sync_downstream_affects", _spy_sync)
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
                source_component="openssl",
            )
        ],
        enabled_impacts=("IMPORTANT", "MODERATE"),
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7-18.el9_2?arch=src",
        StubOsvStatus.AFFECTED,
        "3.0.7",
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    openssl = flaw.affects.get(ps_component="openssl")
    assert openssl.affectedness == Affect.AffectAffectedness.AFFECTED
    assert high_cvss_at_catalog == [True]
    assert flaw.has_high_cvss_score


def test_sync_downstream_empty_versions_list_manual_triage(monkeypatch, ace_enabled):
    """An empty usable versions list is unusable evidence, not NOTAFFECTED."""
    flaw = FlawFactory(
        components=["leftpad"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "leftpad",
                    "ecosystem": "npm",
                    "source_component": "leftpad",
                }
            ],
            ranges=[{"source_component": "leftpad", "versions": [None, ""]}],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:npm/leftpad@1.2.3",
                source_component="leftpad",
                downstream_query="ecosystem:npm",
            )
        ],
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NO_RANGE.value
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_versions_list_normalizes_v_prefix(monkeypatch, ace_enabled):
    """PURL and catalog versions use the same representation for membership."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    ranges = [{"source_component": "leftpad", "versions": ["v1.2.3"]}]
    flaw = FlawFactory(
        components=["leftpad"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "leftpad",
                    "ecosystem": "npm",
                    "source_component": "leftpad",
                }
            ],
            ranges=ranges,
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:npm/leftpad@v1.2.3",
                source_component="leftpad",
                downstream_query="ecosystem:npm",
            )
        ],
    )
    ace_enabled.set_candidates("pkg:npm/leftpad@v1.2.3", [("v1.2.3", "npm")])
    # The engine normalizes the npm "v" prefix on both sides of the
    # membership check.
    ace_enabled.set_extraction("v1.2.3", "", "1.2.3")

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_versions"] == ["v1.2.3"]
    assert affect.assist_meta["osv_version_checked"] == "1.2.3"


@pytest.mark.parametrize(
    ("sibling_version", "expected_status", "expected_version"),
    [
        ("1.0.0", "affected", "1.0.0"),
        ("3.0.0", "not_affected", "2.0.0"),
    ],
)
def test_catalog_hit_records_version_checked_against_sibling_list(
    ace_enabled, sibling_version, expected_status, expected_version
):
    hit = _catalog_hit(
        "rhel-9.8.z",
        "pkg:npm/widget@2.0.0",
        source_component="widget",
        sources=[
            SimpleNamespace(
                dependencies=[
                    SimpleNamespace(version="1.0.0", name="widget", ecosystem="npm")
                ]
            )
        ],
    )
    # Candidates in the engine's order: the row's own versioned purl first,
    # then the matching dependency copy.
    ace_enabled.set_candidates(
        "pkg:npm/widget@2.0.0", [("2.0.0", "npm"), ("1.0.0", "npm")]
    )

    status, _, _, meta = _catalog_hit_range_outcome(
        hit, {"widget": {"versions": [sibling_version]}}
    )

    assert status.value == expected_status
    assert meta["osv_version_checked"] == expected_version


def test_sync_downstream_parent_build_purl_uses_embedded_dep_version(
    monkeypatch, ace_enabled
):
    """
    Downstream catalog ranging must use the bundled component's version from
    sources[].dependencies[], never the parent build PURL's version
    (OSIDB-5947).
    """
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["widget"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "widget",
                    "build_type": "rpm",
                    "source_component": "widget",
                }
            ],
            ranges=[
                {
                    "source_component": "widget",
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                        }
                    ],
                }
            ],
        ),
    )
    dep = SimpleNamespace(version="1.0.0", name="widget", ecosystem="npm")
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
                source_component="widget",
                sources=[SimpleNamespace(dependencies=[dep])],
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src", StubOsvStatus.AFFECTED, "1.0.0"
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == StubOsvStatus.AFFECTED.value
    assert affect.assist_meta["range_source"] == "sibling"
    assert affect.assist_meta["osv_version_checked"] == "1.0.0"


def test_sync_downstream_versions_list_ignores_parent_build_version(
    monkeypatch, ace_enabled
):
    """
    The sibling versions list must be matched against the bundled
    component's version, never the parent build PURL's version (OSIDB-5947).
    """
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["widget"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "widget",
                    "build_type": "rpm",
                    "source_component": "widget",
                }
            ],
            ranges=[{"source_component": "widget", "versions": ["1.0.0"]}],
        ),
    )
    dep = SimpleNamespace(version="1.0.0", name="widget", ecosystem="npm")
    parent_purl = "pkg:rpm/redhat/parent@9.0.0-1?arch=src"
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                parent_purl,
                source_component="widget",
                sources=[SimpleNamespace(dependencies=[dep])],
            )
        ],
    )
    # Only the bundled copy is a membership candidate; the parent build's
    # own version never is (the engine's side of OSIDB-5947, covered by
    # test_version_engine.py).
    ace_enabled.set_candidates(parent_purl, [("1.0.0", "npm")])

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_versions"] == ["1.0.0"]
    assert affect.assist_meta["osv_version_checked"] == "1.0.0"
    assert ace_enabled.candidate_calls == [(parent_purl, ["widget"])]


def test_sync_downstream_versions_list_parent_build_only_is_no_version(
    monkeypatch, ace_enabled
):
    """
    A catalog hit that is only a parent build of the component (carrying no
    version of it) must yield NO_VERSION against a sibling versions list,
    not a membership verdict from the parent build's version (OSIDB-5947).
    """
    flaw = FlawFactory(
        components=["widget"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "widget",
                    "build_type": "rpm",
                    "source_component": "widget",
                }
            ],
            ranges=[{"source_component": "widget", "versions": ["1.0.0"]}],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
                source_component="widget",
                build_name="parent",
            )
        ],
    )
    # A parent build carrying no version of the component has no candidates.
    ace_enabled.set_candidates("pkg:rpm/redhat/parent@9.0.0-1?arch=src", [])

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NO_VERSION.value
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_missing_range_link_manual_triage(monkeypatch, ace_enabled):
    """Missing source_component or range stays NEW with manual-triage."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [{"name": "openssl", "build_type": "rpm", "source_component": "openssl"}],
            ranges=[],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7?arch=src",
                source_component="openssl",
            )
        ],
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert affect.assist_meta["osv_status"] == StubOsvStatus.NO_MATCH.value
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_query_error_manual_triage(monkeypatch, ace_enabled):
    """Porcelain query errors do not create affects and label manual-triage."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                },
                {
                    "name": "curl",
                    "build_type": "rpm",
                    "source_component": "curl",
                },
            ],
            ranges=[
                _OPENSSL_RANGE,
                {
                    "source_component": "curl",
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "8.0.0"}],
                        }
                    ],
                },
            ],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_query_error(downstream_name="openssl"),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/curl@7.9.0?arch=src",
                source_component="curl",
                downstream_name="curl",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/curl@7.9.0?arch=src", StubOsvStatus.AFFECTED, "7.9.0"
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["skipped"] == 1
    assert flaw.affects.count() == 1
    assert flaw.affects.get().ps_component == "curl"
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_affected_unresolvable_stream_manual_triage(
    monkeypatch, ace_enabled
):
    """In-range that auto_resolve leaves NEW must get the manual-triage label."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "missing-stream.z",
                "pkg:rpm/redhat/openssl@3.0.7?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7?arch=src", StubOsvStatus.AFFECTED, "3.0.7"
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NEW
    assert affect.resolution == Affect.AffectResolution.NOVALUE
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()


def test_sync_downstream_invalid_purl_skips_result_and_continues(
    monkeypatch, ace_enabled
):
    """An unparseable purl skips that result and still saves later ones."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "not-a-purl",
                source_component="openssl",
            ),
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7?arch=src",
                source_component="openssl",
            ),
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7?arch=src", StubOsvStatus.AFFECTED, "3.0.7"
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 1
    assert stats["skipped"] == 1
    assert flaw.affects.get().ps_component == "openssl"


def test_sync_uses_only_latest_downstream_catalog(monkeypatch, ace_enabled):
    """Older catalog entries are ignored when a newer one exists."""
    flaw = FlawFactory(
        components=["openssl", "curl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
            older=[
                {
                    "name": "curl",
                    "build_type": "rpm",
                    "source_component": "curl",
                }
            ],
        ),
    )
    calls, _querier = _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7?arch=src",
                source_component="openssl",
            )
        ],
    )
    # 3.0.7 is inside the fixed-at-3.0.9 sibling range, so the hit is
    # AFFECTED; the verdict must be scripted so the test cannot pass while
    # an unscripted comparison is swallowed by the catalog error handler.
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7?arch=src", StubOsvStatus.AFFECTED, "3.0.7"
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert calls[0]["catalog"] == [
        {
            "name": "openssl",
            "build_type": "rpm",
            "source_component": "openssl",
        }
    ]
    # The latest-catalog hit is ranged, not dropped by error handling.
    assert stats["created"] == 1
    affect = flaw.affects.get()
    assert affect.assist_meta["osv_status"] == StubOsvStatus.AFFECTED.value


def test_sync_downstream_leaves_existing_affect(monkeypatch, ace_enabled):
    """Existing matching affects are left unchanged by catalog sync."""
    flaw = FlawFactory(
        components=["openssl"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    hits = [
        _catalog_hit(
            "rhel-9.8.z",
            "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
            source_component="openssl",
        )
    ]
    _patch_catalog(monkeypatch, hits)
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.9-1.el9?arch=src",
        StubOsvStatus.NOT_AFFECTED,
        "3.0.9",
    )

    first = sync_flaw_affects_from_newcli(str(flaw.uuid))
    second = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert first["created"] == 1
    assert second["created"] == 0
    assert second["skipped_existing"] == 1
    assert flaw.affects.get().affectedness == Affect.AffectAffectedness.NOTAFFECTED


def test_sync_downstream_catalog_skips_blocklisted_component(monkeypatch, ace_enabled):
    """Blocklisted Flaw.components reject the whole catalog sync."""
    from collectors.component_mapping.models import BlocklistEntry

    BlocklistEntry.objects.create(name="gitlab", reason="Not shipped")
    flaw = FlawFactory(
        components=["GitLab"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    calls, querier = _patch_catalog(monkeypatch, [])

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["created"] == 0
    assert stats["pre_filtered"] == 1
    assert flaw.labels.filter(name=LABEL_AUTO_REJECTED).exists()
    assert flaw.affects.count() == 0
    assert calls == []
    querier.assert_not_called()


def test_sync_downstream_catalog_runs_chromium_handler(
    monkeypatch, ace_enabled, chromium_streams
):
    """Catalog path runs Chromium once (before catalog), not again after."""
    from apps.ace.tasks import _handle_chromium

    flaw = FlawFactory(
        components=["chromium"],
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        impact=Impact.IMPORTANT,
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    _patch_catalog(
        monkeypatch,
        [
            _catalog_hit(
                "rhel-9.8.z",
                "pkg:rpm/redhat/openssl@3.0.7?arch=src",
                source_component="openssl",
            )
        ],
    )
    ace_enabled.set_verdict(
        "pkg:rpm/redhat/openssl@3.0.7?arch=src", StubOsvStatus.AFFECTED, "3.0.7"
    )
    chromium_calls = []
    real_handle = _handle_chromium

    def _spy(flaw_arg):
        chromium_calls.append(flaw_arg.uuid)
        return real_handle(flaw_arg)

    monkeypatch.setattr("apps.ace.tasks._handle_chromium", _spy)

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert len(chromium_calls) == 1
    assert stats["created"] >= 2
    assert flaw.affects.filter(
        ps_update_stream="fedora-all", ps_component="chromium"
    ).exists()
    assert flaw.affects.filter(ps_component="openssl").exists()


def test_sync_important_downstream_catalog_off_by_default(
    monkeypatch, ace_enabled, result
):
    """Empty OSIDB_AFFECTS_DOWNSTREAM_CATALOG_ENABLED_IMPACTS keeps component search."""
    flaw = FlawFactory(
        components=["openssl"],
        impact=Impact.IMPORTANT,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "jbcs-httpd24-openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    search_calls = []
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        _recording_querier(
            {
                "openssl": [
                    result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.7?arch=src")
                ],
                "jbcs-httpd24-openssl": [
                    result(
                        "rhel-9.8.z",
                        "pkg:rpm/redhat/jbcs-httpd24-openssl@1.1.1k?arch=src",
                    )
                ],
            },
            search_calls,
            [],
        ),
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert [terms for terms, _ in search_calls] == [["openssl"]]


def test_sync_moderate_downstream_catalog_keeps_component_search(
    monkeypatch, ace_enabled, result
):
    """Impacts outside the setting ignore the catalog and search Flaw.components."""
    flaw = FlawFactory(
        components=["openssl", "curl"],
        impact=Impact.MODERATE,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta=_downstream_meta(
            [
                {
                    "name": "jbcs-httpd24-openssl",
                    "build_type": "rpm",
                    "source_component": "openssl",
                }
            ],
            ranges=[_OPENSSL_RANGE],
        ),
    )
    search_calls = []
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        _recording_querier(
            {
                "openssl": [
                    result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.7?arch=src")
                ],
                "curl": [result("rhel-9.8.z", "pkg:rpm/redhat/curl@1?arch=src")],
                "jbcs-httpd24-openssl": [
                    result(
                        "rhel-9.8.z",
                        "pkg:rpm/redhat/jbcs-httpd24-openssl@1.1.1k?arch=src",
                    )
                ],
            },
            search_calls,
            [],
        ),
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert sorted(terms for terms, _ in search_calls) == [["curl"], ["openssl"]]


def test_sync_moderate_empty_downstream_catalog_keeps_component_search(
    monkeypatch, ace_enabled, result
):
    """An empty catalog only suppresses component search for enabled impacts."""
    flaw = FlawFactory(
        components=["openssl"],
        impact=Impact.MODERATE,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
        aegis_meta={"_downstream": [{"type": "AI-Bot", "value": []}]},
    )
    search_calls = []
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier",
        _recording_querier(
            {
                "openssl": [
                    result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.0.7?arch=src")
                ]
            },
            search_calls,
            [],
        ),
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert [terms for terms, _ in search_calls] == [["openssl"]]
    assert stats["created"] == 1


def _setup_hummingbird_stream():
    """Create the HUM module/stream so affects on it are recognized as Hummingbird.

    ``Affect.is_hummingbird`` resolves via ``ps_update_stream`` -> module
    ``bts_key == "HUM"``, which the REVIEW routing relies on.
    """
    module = PsModuleFactory(name="hummingbird-1", bts_key="HUM")
    PsUpdateStreamFactory(name="hummingbird-1", ps_module=module)


def test_review_needed_applied_for_manual_flaw_with_only_hummingbird_affects(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """MANUAL flaw whose only affects are Hummingbird ones -> review-needed label."""
    from apps.ace.tasks import sync_hummingbird_affects

    _setup_hummingbird_stream()
    flaw = FlawFactory(
        components=["urllib3"],
        embargoed=False,
        workflow_name="MANUAL",
        workflow_state="TRIAGE",
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )
    sync_hummingbird_affects(str(flaw.uuid))

    assert flaw.affects.count() == len(urllib3_results)
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_REVIEW_NEEDED).exists()


def test_review_needed_not_applied_for_non_manual_flaw(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """Flaw not in MANUAL (legitimate Hummingbird-only) -> no REVIEW routing.

    This is the "rightfully only Hummingbird affects" case: ACE did not fail (the
    flaw is not in MANUAL), it simply found nothing downstream beyond Hummingbird,
    so the flaw should finalize normally rather than wait for human approval.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    _setup_hummingbird_stream()
    flaw = FlawFactory(
        components=["urllib3"],
        embargoed=False,
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )
    sync_hummingbird_affects(str(flaw.uuid))

    assert flaw.affects.count() == len(urllib3_results)
    assert not WorkflowLabel.objects.filter(
        flaw=flaw, name=LABEL_REVIEW_NEEDED
    ).exists()


def test_review_needed_not_applied_when_regular_affect_exists(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """MANUAL flaw that also has a regular affect -> no REVIEW routing."""
    from apps.ace.tasks import sync_hummingbird_affects

    _setup_hummingbird_stream()
    flaw = FlawFactory(
        components=["urllib3"],
        embargoed=False,
        workflow_name="MANUAL",
        workflow_state="TRIAGE",
    )
    # A pre-existing regular (non-Hummingbird) affect means ACE did not fail to fill.
    AffectFactory(flaw=flaw)

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )
    sync_hummingbird_affects(str(flaw.uuid))

    assert flaw.affects.count() == len(urllib3_results) + 1
    assert not WorkflowLabel.objects.filter(
        flaw=flaw, name=LABEL_REVIEW_NEEDED
    ).exists()


@pytest.mark.enable_signals
def test_review_needed_moves_manual_flaw_to_review_end_to_end(
    monkeypatch, ace_enabled, urllib3_results, mock_querier
):
    """End to end: a MANUAL flaw with only Hummingbird affects ends up in REVIEW.

    With signals (and therefore workflow classification) active, applying
    manual-triage puts the flaw in MANUAL; the Hummingbird task then fills, routes,
    and the resulting review-needed label reclassifies the flaw into REVIEW.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    _setup_hummingbird_stream()
    flaw = FlawFactory(
        components=["urllib3"],
        embargoed=False,
        task_key="TASK-REVIEW-ACE",
        impact=Impact.MODERATE,
    )
    WorkflowLabel.objects.create(flaw=flaw, name=LABEL_MANUAL_TRIAGE)
    flaw.refresh_from_db()
    assert flaw.workflow_name == "MANUAL"

    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"urllib3": urllib3_results})
    )
    sync_hummingbird_affects(str(flaw.uuid))

    flaw.refresh_from_db()
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_REVIEW_NEEDED).exists()
    assert flaw.workflow_name == "REVIEW"


def test_review_needed_applied_after_partial_hummingbird_sync_failure(
    monkeypatch, ace_enabled, urllib3_results
):
    """Routing must run even when a later component's query raises mid-sync.

    Component "urllib3" commits Hummingbird affects in its own transaction, then
    the query for component "boom" raises. Those committed affects resolve without
    a tracker, so a MANUAL flaw left unrouted can auto-classify to DONE. The REVIEW
    routing check must therefore still run on the partial-failure path, while the
    original exception is preserved.
    """
    from apps.ace.tasks import sync_hummingbird_affects

    _setup_hummingbird_stream()
    flaw = FlawFactory(
        components=["urllib3", "boom"],
        embargoed=False,
        workflow_name="MANUAL",
        workflow_state="TRIAGE",
    )

    def _search(terms, **kwargs):
        component = terms[0]
        if component == "boom":
            raise RuntimeError("newtopia query failed for boom")
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = urllib3_results
        filtered_qs.filter.return_value = filtered_qs
        filtered_qs.exclude.return_value = filtered_qs
        filtered_qs.deduplicate.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    querier = MagicMock()
    querier.return_value.search.side_effect = _search
    monkeypatch.setattr("apps.ace.tasks.NewtopiaQuerier", querier)

    # The original synchronization error must still surface.
    with pytest.raises(RuntimeError, match="newtopia query failed for boom"):
        sync_hummingbird_affects(str(flaw.uuid))

    # The first component's affects were committed before the failure, leaving the
    # flaw Hummingbird-only.
    assert flaw.affects.hummingbird().exists()
    assert not flaw.affects.not_hummingbird().exists()
    # Routing must still have run, so the MANUAL flaw cannot silently reach DONE.
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_REVIEW_NEEDED).exists()


class _FakeManualTriageKernelSettings:
    """AffectSettings double routing the ``kernel`` component to manual triage."""

    chromium_components: list = []
    manual_triage_components = {"kernel": []}


@pytest.mark.enable_signals
def test_review_needed_applied_when_qualification_moves_flaw_to_manual(monkeypatch):
    """Qualification moving a Hummingbird-only flaw to MANUAL must re-check routing.

    Event order that bypasses the approval gate:
      1. Hummingbird finishes while the flaw is not yet MANUAL, so the routing
         check inside the Hummingbird task returns early and applies no label.
         The flaw is left with only Hummingbird affects (modelled here by
         creating them directly).
      2. qualify_flaw_for_ace later applies manual-triage, moving the flaw to
         MANUAL. That label does not enqueue ACE (apps/ace/signals.py only
         enqueues on auto-affects), and the ACE task's workflow gate would refuse
         a MANUAL flaw anyway, so neither sync task re-runs routing.

    The Hummingbird-only flaw would then sit in MANUAL without the review-needed
    gate and could auto-classify to DONE. Routing must therefore also run after
    manual qualification.
    """
    from apps.ace.tasks import qualify_flaw_for_ace

    _setup_hummingbird_stream()
    # CWE and cve_description keep the flaw out of the NEW state so it is ACE
    # eligible (a DEFAULT, non-terminal state) when qualification runs.
    flaw = FlawFactory(
        components=["kernel"],
        embargoed=False,
        task_key="TASK-REVIEW-QUALIFY",
        impact=Impact.MODERATE,
        cwe_id="CWE-79",
        cve_description="Some description",
        workflow_name="DEFAULT",
        workflow_state="TRIAGE",
    )
    # Hummingbird ran earlier (flaw not MANUAL then): only Hummingbird affects exist.
    AffectFactory(
        flaw=flaw,
        ps_module="hummingbird-1",
        ps_update_stream="hummingbird-1",
        affectedness=Affect.AffectAffectedness.AFFECTED,
        resolution=Affect.AffectResolution.DELEGATED,
    )
    flaw.refresh_from_db()
    assert flaw.affects.hummingbird().exists()
    assert not flaw.affects.not_hummingbird().exists()
    assert flaw.workflow_name != "MANUAL"
    assert not WorkflowLabel.objects.filter(
        flaw=flaw, name=LABEL_REVIEW_NEEDED
    ).exists()

    # Qualification routes "kernel" to manual triage -> the flaw becomes MANUAL.
    monkeypatch.setattr(
        "apps.ace.tasks.AffectSettings", _FakeManualTriageKernelSettings
    )
    qualify_flaw_for_ace(str(flaw.uuid))

    flaw.refresh_from_db()
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_MANUAL_TRIAGE).exists()
    # Routing must have run at qualification, so the flaw cannot silently reach DONE.
    assert WorkflowLabel.objects.filter(flaw=flaw, name=LABEL_REVIEW_NEEDED).exists()
    assert flaw.workflow_name == "REVIEW"
