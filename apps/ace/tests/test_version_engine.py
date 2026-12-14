"""Real lib_newtopia version-engine regression tests for ACE.

The rest of the ACE suite stubs the version comparison engine (see
``apps.ace.tests.version_stubs``), so this module is the only place
where the contract between ACE and the library is verified end to end:
that the inputs ACE feeds the engine — result rows, component names,
ecosystems, range expressions and sibling version lists — produce the
expected verdicts, and that the scripted doubles keep matching the
library surface they replace.

The library lives on the internal Nexus repository and is not part of the
public CI environment, so these tests skip when it is missing. To run
them locally, install the package into the testrunner container first —
see "Testing ACE with lib-newtopia" in ``docs/developer/DEVELOP.md`` or
use ``make testrunner.ace-version-engine``. A run that explicitly asks
for this suite (``--ace-require-newtopia``) fails instead of skipping,
so a missing installation cannot pass unnoticed.
"""

import dataclasses
import inspect
from types import SimpleNamespace

import pytest

from apps.ace.osv_ranges import osv_entry_to_package_info
from apps.ace.tasks import (
    HAS_LIB_NEWTOPIA,
    _catalog_hit_range_outcome,
    _osv_version_status,
    sync_flaw_affects_from_newcli,
)
from apps.ace.tests.version_stubs import (
    ScriptedVersionRangeEvaluator,
    StubOsvStatus,
    scripted_extract_upstream_version,
    scripted_result_version_candidates,
)
from osidb.models.affect import Affect
from osidb.tests.factories import (
    FlawFactory,
    PsUpdateStreamFactory,
    UpstreamDataFactory,
)

if HAS_LIB_NEWTOPIA:
    from lib_newtopia.version import (
        OsvStatus,
        determine_status,
        extract_upstream_version,
        parse_version_range_or,
    )
    from lib_newtopia.version_range import (
        VersionCandidate,
        VersionRangeEvaluator,
        VersionRangeOutcome,
        result_version_candidates,
    )

pytestmark = [
    pytest.mark.unit,
    pytest.mark.real_newtopia,
    pytest.mark.skipif(
        not HAS_LIB_NEWTOPIA, reason="lib_newtopia (>= 1.2.1) not installed"
    ),
]


@pytest.fixture
def real_engine(monkeypatch):
    """Open the ACE task gates while keeping the real comparison engine."""
    monkeypatch.setattr("apps.ace.tasks._is_strict_package", lambda *_a, **_k: True)


def _row(purl, *, sources=None, build_nvr=None, build_name=None):
    """Minimal lib_newtopia result row."""
    return SimpleNamespace(
        ps_update_stream="rhel-9.8.z",
        purls=[purl],
        sources=sources,
        build_nvr=build_nvr,
        build_name=build_name,
    )


def _dep(version, name="widget", ecosystem="npm"):
    return SimpleNamespace(version=version, name=name, ecosystem=ecosystem)


def _hit(purl, *, sources=None, source_component="widget", build_name=None):
    """Minimal downstream catalog hit row."""
    return SimpleNamespace(
        ps_update_stream="rhel-9.8.z",
        purls=[purl],
        build_nvr=f"{build_name or source_component}-9.0.0-1",
        build_name=build_name or source_component,
        ps_module="rhel-9",
        source_component=source_component,
        downstream_name=source_component,
        downstream_query="build_type:rpm",
        sources=sources,
    )


def _pkg_info(**entry):
    return osv_entry_to_package_info(entry)


def _widget_range():
    return _pkg_info(
        purl="pkg:npm/widget",
        name="widget",
        ecosystem="npm",
        ranges=[
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}
        ],
        versions=[],
    )


def _openssl_range():
    return _pkg_info(
        purl="pkg:rpm/redhat/openssl",
        name="openssl",
        ecosystem="Linux",
        ranges=[
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "3.0.9"}],
            }
        ],
        versions=[],
    )


# ── Range comparison through ACE's component-path entry point ────────────────


def test_engine_version_in_and_out_of_range():
    """The engine decides affectedness from the row's own version."""
    pkg_info = _widget_range()

    status, range_str, version, meta = _osv_version_status(
        pkg_info, _row("pkg:npm/widget@1.0.0"), query_component=["widget"]
    )
    assert status is OsvStatus.AFFECTED
    assert range_str == "< 2.0.0"
    assert version == "1.0.0"
    assert meta == {}

    status, _, version, _ = _osv_version_status(
        pkg_info, _row("pkg:npm/widget@2.0.0"), query_component=["widget"]
    )
    assert status is OsvStatus.NOT_AFFECTED
    assert version == "2.0.0"


def test_engine_renamed_own_build_ranged_by_component_names():
    """The resolved downstream name identifies the RPM for CPAN's DBI."""
    pkg_info = _pkg_info(
        purl="pkg:cpan/DBI",
        name="DBI",
        ecosystem="cpan",
        ranges=[
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.632"}]}
        ],
        versions=[],
    )

    status, range_str, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/perl-DBI@1.643-7.el9?arch=src"),
        query_component=["perl-DBI", "DBI"],
    )

    assert status is OsvStatus.NOT_AFFECTED
    assert range_str == "< 1.632"
    assert version == "1.643"


def test_engine_parent_build_ranged_by_bundled_component_version():
    """A parent build PURL is ranged by the bundled component's version
    (OSIDB-5947)."""
    row = _row(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
        sources=[SimpleNamespace(dependencies=[_dep("1.0.0")])],
    )
    status, _, version, _ = _osv_version_status(
        _widget_range(), row, query_component=["widget"]
    )
    assert status is OsvStatus.AFFECTED
    assert version == "1.0.0"


def test_engine_parent_build_without_component_version_is_no_version():
    """A parent build carrying no version of the component is NO_VERSION —
    never a verdict from the parent build's own version (OSIDB-5947)."""
    row = _row(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
        build_nvr="parent-9.0.0-1",
        build_name="parent",
    )
    status, _, version, _ = _osv_version_status(
        _widget_range(), row, query_component=["widget"]
    )
    assert status is OsvStatus.NO_VERSION
    assert version is None


def test_engine_multiple_embedded_copies_any_in_range_wins():
    """A known-fixed copy must not mask a vulnerable one (OSIDB-5947)."""
    row = _row(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
        sources=[SimpleNamespace(dependencies=[_dep("2.5.0"), _dep("1.0.0")])],
    )
    status, _, version, _ = _osv_version_status(
        _widget_range(), row, query_component=["widget"]
    )
    assert status is OsvStatus.AFFECTED
    assert version == "1.0.0"


def test_engine_container_purl_uses_embedded_dep_version():
    """An OCI PURL without a version is ranged by the dependency copy."""
    row = _row(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        sources=[
            SimpleNamespace(
                dependencies=[
                    SimpleNamespace(
                        version="3.5.1-7.el9_7.x86_64", name="openssl", ecosystem="rpm"
                    )
                ]
            )
        ],
    )
    status, _, version, _ = _osv_version_status(
        _openssl_range(), row, query_component=["openssl"]
    )
    assert status is OsvStatus.NOT_AFFECTED
    assert version == "3.5.1"


def test_engine_rpm_epoch_and_release_stripped():
    """RPM epochs and releases normalize before the range check."""
    status, _, version, _ = _osv_version_status(
        _openssl_range(),
        _row("pkg:rpm/redhat/openssl@1:3.0.7-1?arch=src"),
        query_component=["openssl"],
    )
    assert status is OsvStatus.AFFECTED
    assert version == "3.0.7"


def test_engine_maven_range_parsed_in_pkg_info_ecosystem():
    """A Maven range keeps dashed versions instead of RPM-stripping them."""
    pkg_info = _pkg_info(
        purl="pkg:maven/com.fasterxml.jackson.core/jackson-core",
        name="jackson-core",
        ecosystem="Maven",
        ranges=[
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "1.2.3-4.el9"}],
            }
        ],
        versions=[],
    )
    status, _, version, _ = _osv_version_status(
        pkg_info,
        _row("pkg:maven/com.fasterxml.jackson.core/jackson-core@1.2.3-4.el9"),
        query_component=["jackson-core"],
    )
    assert status is OsvStatus.NOT_AFFECTED
    assert version == "1.2.3-4.el9"


def test_engine_build_nvr_fallback_when_build_is_component():
    """A versionless container row falls back to the build's own NVR when
    the build itself is the queried component."""
    row = _row(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        build_nvr="openssl-3.5.1-7.el9_7",
        build_name="openssl",
    )
    status, _, version, _ = _osv_version_status(
        _openssl_range(), row, query_component=["openssl"]
    )
    assert status is OsvStatus.NOT_AFFECTED
    assert version == "3.5.1"


def test_engine_unrelated_build_nvr_is_no_version():
    """A build NVR naming another component is never the version source."""
    row = _row(
        "pkg:oci/openssl-container?repository_url=registry.redhat.io/openssl",
        build_nvr="python-cryptography-container-42.0.8-1.hum1",
        build_name="python-cryptography-container",
    )
    status, _, version, _ = _osv_version_status(
        _openssl_range(), row, query_component=["openssl"]
    )
    assert status is OsvStatus.NO_VERSION
    assert version is None


def test_engine_unversioned_dependency_is_unknown():
    """A present-but-unversioned embedded copy proves nothing: UNKNOWN, so
    a known-fixed copy cannot mask it."""
    row = _row(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
        sources=[SimpleNamespace(dependencies=[_dep(None)])],
    )
    status, _, version, _ = _osv_version_status(
        _widget_range(), row, query_component=["widget"]
    )
    assert status is OsvStatus.UNKNOWN
    assert version is None


def test_engine_go_v_prefix_against_semver_range():
    """Go 'v'-prefixed versions normalize and compare numerically against
    a SEMVER range."""
    pkg_info = _pkg_info(
        purl="pkg:golang/github.com/go-chi/chi/v5",
        name="github.com/go-chi/chi/v5",
        ecosystem="Go",
        ranges=[
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "5.2.2"}]}
        ],
        versions=[],
    )
    status, _, version, _ = _osv_version_status(
        pkg_info,
        _row("pkg:golang/github.com/go-chi/chi/v5@v5.2.0"),
        query_component=["github.com/go-chi/chi/v5", "chi"],
    )
    assert status is OsvStatus.AFFECTED
    assert version == "5.2.0"


# ── RPM upper-bound policy (OSIDB-5953) ───────────────────────────────────────


def _curl_range(events):
    """OSV package info for curl with the given ECOSYSTEM events."""
    return _pkg_info(
        purl="pkg:generic/curl",
        name="curl",
        ecosystem="Linux",
        ranges=[{"type": "ECOSYSTEM", "events": events}],
        versions=[],
    )


def test_engine_rpm_below_introduction_is_affected():
    """An RPM build whose base version is below the upstream
    introduced bound is not proof the vulnerable code is absent
    (backports, CVE-2026-86409) — the fix boundary alone rules builds out."""
    pkg_info = _curl_range([{"introduced": "7.75.0"}, {"fixed": "8.22.0"}])
    status, range_str, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/curl@7.61.1-14.el8?arch=src"),
        query_component=["curl"],
    )
    assert status is OsvStatus.AFFECTED
    assert range_str == ">= 7.75.0, < 8.22.0"
    assert version == "7.61.1"
    assert meta["rpm_upper_bound"] == "8.22.0"


def test_engine_rpm_at_or_above_fix_is_not_affected():
    """At or above the first fixed version the vulnerable code is gone:
    NOTAFFECTED keeps the upper-bound justification."""
    pkg_info = _curl_range([{"introduced": "7.75.0"}, {"fixed": "8.22.0"}])
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/curl@8.22.0-1.el9?arch=src"),
        query_component=["curl"],
    )
    assert status is OsvStatus.NOT_AFFECTED
    assert version == "8.22.0"
    assert meta["rpm_upper_bound"] == "8.22.0"


def test_engine_rpm_renamed_build_below_introduction_is_affected():
    """A renamed downstream RPM is identified by the component names and
    gets the same upper-bound-only comparison."""
    pkg_info = _pkg_info(
        purl="pkg:cpan/DBI",
        name="DBI",
        ecosystem="cpan",
        ranges=[
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "1.6450"}, {"fixed": "1.6500"}],
            }
        ],
        versions=[],
    )
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/perl-DBI@1.643-7.el9?arch=src"),
        query_component=["perl-DBI", "DBI"],
    )
    assert status is OsvStatus.AFFECTED
    assert version == "1.643"
    assert meta["rpm_upper_bound"] == "1.6500"


def test_engine_rpm_introduced_only_below_introduction_is_unknown():
    """An open-ended range identifies no first-fixed version, so an
    out-of-range own RPM build (cleared by the untrusted lower bound)
    stays inconclusive."""
    pkg_info = _curl_range([{"introduced": "7.75.0"}])
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/curl@7.61.1-1.el8?arch=src"),
        query_component=["curl"],
    )
    assert status is OsvStatus.UNKNOWN
    assert version is None
    assert meta["rpm_upper_bound_skipped"] == "no_fix_boundary"


def test_engine_rpm_introduced_only_in_range_stays_affected():
    """With no fixed version anywhere, the introduced bound may still
    confirm affectedness — an in-range own RPM build is AFFECTED; only the
    ruling-out direction needs a boundary."""
    pkg_info = _curl_range([{"introduced": "7.75.0"}])
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/curl@9.5.0-1.el8?arch=src"),
        query_component=["curl"],
    )
    assert status is OsvStatus.AFFECTED
    assert version == "9.5.0"
    assert meta["rpm_upper_bound_skipped"] == "no_fix_boundary"


@pytest.mark.parametrize(
    ("row_version", "expected_status", "expected_meta"),
    [
        # Below every known fix: no fix can be in the build's lineage.
        ("7.61.1", "affected", {"rpm_fix_bounds": ["7.88.0", "8.22.0"]}),
        # Between the fix boundaries of disjoint release branches: which
        # bound applies is not established.
        (
            "8.0.1",
            "unknown",
            {"rpm_upper_bound_skipped": "ambiguous_fix_boundary"},
        ),
        # At or above every known fix: conclusively fixed.
        (
            "8.23.0",
            "not_affected",
            {"rpm_fix_bounds": ["7.88.0", "8.22.0"]},
        ),
    ],
)
def test_engine_rpm_disjoint_fixes_regions(row_version, expected_status, expected_meta):
    """Disjoint release-branch fixes decide per region: below
    every fix the build is affected, at or above every fix it is
    NOT_AFFECTED, and the gap between fixes stays inconclusive — even where
    the full range would have said not_affected."""
    pkg_info = _curl_range(
        [
            {"introduced": "7.75.0"},
            {"fixed": "7.88.0"},
            {"introduced": "8.1.0"},
            {"fixed": "8.22.0"},
        ]
    )
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row(f"pkg:rpm/redhat/curl@{row_version}-1.el8?arch=src"),
        query_component=["curl"],
    )
    expected = OsvStatus(expected_status)
    assert status is expected
    assert meta == expected_meta
    if expected is OsvStatus.UNKNOWN:
        assert version is None
    else:
        # A decided comparison records the upstream version it checked.
        assert version == row_version


def test_engine_rpm_above_one_fix_below_another_is_unknown():
    """A 3.0 build with first-fixed versions 2.0.0 and 4.0.0 is above
    one fix but below the other — a group stays unresolved, so the build
    must not be cleared."""
    pkg_info = _curl_range(
        [
            {"introduced": "1.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "3.5.0"},
            {"fixed": "4.0.0"},
        ]
    )
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/curl@3.0.0-1.el8?arch=src"),
        query_component=["curl"],
    )
    assert status is OsvStatus.UNKNOWN
    assert version is None
    assert meta["rpm_upper_bound_skipped"] == "ambiguous_fix_boundary"


def test_engine_rpm_last_affected_only_is_unknown():
    """``last_affected`` names the last known-affected version, not the
    first fixed one: the version after it is not necessarily fixed, so
    RPM versions of the component stay inconclusive."""
    pkg_info = _curl_range([{"introduced": "7.0.0"}, {"last_affected": "7.61.1"}])
    status, _, version, meta = _osv_version_status(
        pkg_info,
        _row("pkg:rpm/redhat/curl@7.70.0-1.el8?arch=src"),
        query_component=["curl"],
    )
    assert status is OsvStatus.UNKNOWN
    assert version is None
    assert meta["rpm_upper_bound_skipped"] == "no_fix_boundary"


def test_engine_embedded_rpm_copy_below_introduction_is_affected():
    """An embedded RPM copy of the component — e.g. inside an RHCOS node
    build — is an RPM version like the component's own build: it is ranged
    by the fix boundary, never cleared by the introduced bound."""
    pkg_info = _curl_range([{"introduced": "7.75.0"}, {"fixed": "8.22.0"}])
    row = _row(
        "pkg:oci/rhcos?repository_url=registry.redhat.io/rhcos",
        build_name="rhcos",
        build_nvr="rhcos-20260101.0",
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
    status, _, version, meta = _osv_version_status(
        pkg_info, row, query_component=["curl"]
    )
    assert status is OsvStatus.AFFECTED
    assert version == "7.61.1"
    assert meta["rpm_upper_bound"] == "8.22.0"


def test_engine_embedded_npm_copy_keeps_full_range():
    """A copy of the component in another packaging ecosystem — e.g. an npm
    package embedded in a larger build — is ranged by its own version with
    the full range; the RPM policy never applies to it."""
    pkg_info = _pkg_info(
        purl="pkg:npm/leftpad",
        name="leftpad",
        ecosystem="npm",
        ranges=[
            {"type": "SEMVER", "events": [{"introduced": "1.5.0"}, {"fixed": "2.0.0"}]}
        ],
        versions=[],
    )
    row = _row(
        "pkg:oci/parent-container?repository_url=registry.redhat.io/parent",
        sources=[
            SimpleNamespace(
                dependencies=[
                    SimpleNamespace(version="1.0.0", name="leftpad", ecosystem="npm")
                ]
            )
        ],
    )
    status, _, version, meta = _osv_version_status(
        pkg_info, row, query_component=["leftpad"]
    )
    assert status is OsvStatus.NOT_AFFECTED
    assert version == "1.0.0"
    assert meta == {}


@pytest.mark.parametrize(
    ("downstream_name", "expected_status", "expected_version"),
    [
        ("github.com/go-chi/chi", "affected", "5.2.0"),
        ("chi", "no_version", None),
    ],
)
def test_engine_catalog_osv_short_seed_go_major(
    downstream_name: str, expected_status: str, expected_version: str | None
):
    """The short seed selects the OSV range; the full name identifies the row."""
    # This row only has a module version; there is no build NVR to fall back to.
    hit = SimpleNamespace(
        purls=["pkg:golang/github.com/go-chi/chi@v5.2.0"],
        source_component="chi",
        downstream_name=downstream_name,
    )
    osv_purls = [
        {
            "purl": "pkg:golang/github.com/go-chi/chi/v5",
            "name": "github.com/go-chi/chi/v5",
            "ecosystem": "Go",
            "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "5.2.2"}]}
            ],
            "versions": [],
        }
    ]

    status, _, _, meta = _catalog_hit_range_outcome(hit, {}, osv_purls=osv_purls)

    assert status.value == expected_status
    assert meta["range_source"] == "osv"
    assert meta["osv_range_used"] == "< 5.2.2"
    assert meta["osv_version_checked"] == expected_version


# ── Sibling versions-list membership through the catalog entry point ────────


def test_engine_catalog_versions_list_ignores_parent_build_version():
    """Membership is checked against the bundled copy, never the parent
    build's own version (OSIDB-5947)."""
    hit = _hit(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
        sources=[SimpleNamespace(dependencies=[_dep("1.0.0")])],
    )
    status, _, _, meta = _catalog_hit_range_outcome(
        hit, {"widget": {"versions": ["1.0.0"]}}
    )
    assert status is OsvStatus.AFFECTED
    assert meta["osv_version_checked"] == "1.0.0"


def test_engine_catalog_versions_list_parent_build_only_is_no_version():
    """A parent-only hit has no membership candidate (OSIDB-5947)."""
    hit = _hit(
        "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
        source_component="widget",
        build_name="parent",
    )
    status, _, _, meta = _catalog_hit_range_outcome(
        hit, {"widget": {"versions": ["1.0.0"]}}
    )
    assert status is OsvStatus.NO_VERSION
    assert meta["osv_version_checked"] is None


def test_engine_catalog_versions_list_normalizes_v_prefix():
    """npm "v" prefixes normalize on both sides of the membership check."""
    hit = _hit("pkg:npm/leftpad@v1.2.3", source_component="leftpad")
    status, _, _, meta = _catalog_hit_range_outcome(
        hit, {"leftpad": {"versions": ["v1.2.3"]}}
    )
    assert status is OsvStatus.AFFECTED
    assert meta["osv_version_checked"] == "1.2.3"


def test_engine_catalog_versions_list_keeps_upstream_prerelease():
    """Sibling versions keep dashed prereleases; only build versions strip.

    The hit is the component's own RPM build and its version is absent from
    the list: a versions list identifies no first-fixed version, so the
    membership miss cannot rule the build out — it stays inconclusive."""
    hit = _hit(
        "pkg:rpm/redhat/leftpad@1.0.0-1.el9?arch=src", source_component="leftpad"
    )
    status, _, _, meta = _catalog_hit_range_outcome(
        hit, {"leftpad": {"versions": ["1.0.0-beta1"]}}
    )
    assert status is OsvStatus.UNKNOWN
    assert meta["osv_version_checked"] is None
    assert meta["rpm_upper_bound_skipped"] == "no_fix_boundary"


# ── Range expression semantics on the expressions ACE emits ─────────────────


def test_engine_disjoint_range_status():
    """Versions outside all disjoint OR groups are NOT_AFFECTED."""
    constraints = parse_version_range_or(
        ">= 2.15.0, < 2.18.6 || >= 2.19.0, < 2.21.1", "maven"
    )
    # 2.21.4 is above the 2.21.1 fix → not affected
    assert determine_status("2.21.4", constraints) == OsvStatus.NOT_AFFECTED
    # 2.18.6 is at the fix boundary → not affected
    assert determine_status("2.18.6", constraints) == OsvStatus.NOT_AFFECTED
    # 2.17.0 is inside the first range → affected
    assert determine_status("2.17.0", constraints) == OsvStatus.AFFECTED
    # 2.20.0 is inside the second range → affected
    assert determine_status("2.20.0", constraints) == OsvStatus.AFFECTED
    # 2.14.0 is below the first range's start → not affected
    assert determine_status("2.14.0", constraints) == OsvStatus.NOT_AFFECTED


def test_engine_open_ended_range_status():
    """An introduced-only group stays vulnerable above its introduction."""
    constraints = parse_version_range_or(">= 1.0.0, < 1.2.0 || >= 2.0.0", "maven")
    assert determine_status("1.1.0", constraints) == OsvStatus.AFFECTED
    assert determine_status("2.5.0", constraints) == OsvStatus.AFFECTED
    assert determine_status("1.3.0", constraints) == OsvStatus.NOT_AFFECTED


def test_engine_unbounded_with_bounded_range_status():
    """An unbounded group keeps versions below a bounded interval affected."""
    constraints = parse_version_range_or(">= 0 || >= 2.0.0, < 2.5.0", "pypi")
    # 0.5.0 is below the bounded range but inside the unbounded one
    assert determine_status("0.5.0", constraints) == OsvStatus.AFFECTED
    # 2.3.0 is inside the bounded range
    assert determine_status("2.3.0", constraints) == OsvStatus.AFFECTED


# ── Correspondence between the scripted doubles and the library ─────────────


def _param_shape(func):
    """Parameter names and kinds — the callable shape ACE relies on."""
    return [
        (name, param.kind)
        for name, param in inspect.signature(func).parameters.items()
        if name != "self"
    ]


def test_engine_stub_enum_matches_library():
    """StubOsvStatus must track the real OsvStatus members and values."""
    assert {m.name: m.value for m in StubOsvStatus} == {
        m.name: m.value for m in OsvStatus
    }


def test_engine_stub_callables_match_library_surface():
    """The doubles must stay callable exactly the way ACE calls the library
    and answer with the outcome attributes ACE reads."""
    assert _param_shape(ScriptedVersionRangeEvaluator.__init__) == _param_shape(
        VersionRangeEvaluator.__init__
    )
    assert _param_shape(ScriptedVersionRangeEvaluator.evaluate) == _param_shape(
        VersionRangeEvaluator.evaluate
    )
    assert _param_shape(scripted_result_version_candidates) == _param_shape(
        result_version_candidates
    )
    assert _param_shape(scripted_extract_upstream_version) == _param_shape(
        extract_upstream_version
    )
    # ACE reads .status, .version and .candidates off the evaluation
    # outcome, and .ecosystem and .source off each candidate.
    assert {"status", "version", "candidates"} <= {
        field.name for field in dataclasses.fields(VersionRangeOutcome)
    }
    assert {"version", "ecosystem", "source"} <= {
        field.name for field in dataclasses.fields(VersionCandidate)
    }


# ── End to end through the Celery task ───────────────────────────────────────


@pytest.mark.django_db
def test_engine_task_marks_notaffected_outside_range(
    monkeypatch, real_engine, mock_querier, result, upstream_purls_openssl_rpm
):
    """The task creates a NOTAFFECTED affect for an out-of-range version."""
    flaw = FlawFactory(
        components=["openssl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_openssl_rpm)
    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src"),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"openssl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 1
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.NOTAFFECTED
    assert affect.assist_meta["osv_version_checked"] == "3.5.1"


@pytest.mark.django_db
def test_engine_task_rpm_below_introduction_is_affected(
    monkeypatch, real_engine, mock_querier, result, upstream_purls_curl_linux
):
    """End to end: the curl build at 7.61.1 that full-range comparison used
    to mark NOTAFFECTED (CVE-2026-86409) must become affected through its
    own build's version and the fix boundary."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)
    results = [
        result("rhel-9.8.z", "pkg:rpm/redhat/curl@7.61.1-14.el9?arch=src"),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"curl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == "affected"
    assert affect.assist_meta["osv_version_checked"] == "7.61.1"
    assert affect.assist_meta["osv_range_used"] == ">= 7.75.0, < 8.22.0"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


@pytest.mark.django_db
def test_engine_task_embedded_rpm_copy_below_introduction_is_affected(
    monkeypatch, real_engine, mock_querier, upstream_purls_curl_linux
):
    """End to end: an RHCOS-style node build that embeds curl 7.61.1 is
    affected through the embedded RPM copy's version, ranged by the fix
    boundary — never cleared by the introduced bound."""
    PsUpdateStreamFactory(name="rhel-9.8.z")
    flaw = FlawFactory(
        components=["curl"], workflow_name="DEFAULT", workflow_state="TRIAGE"
    )
    UpstreamDataFactory(flaw=flaw, upstream_purls=upstream_purls_curl_linux)
    results = [
        SimpleNamespace(
            ps_update_stream="rhel-9.8.z",
            purls=["pkg:oci/rhcos?repository_url=registry.redhat.io/rhcos"],
            build_name="rhcos",
            build_nvr="rhcos-20260101.0",
            sources=[
                SimpleNamespace(
                    dependencies=[
                        SimpleNamespace(
                            version="7.61.1-14.el8.x86_64",
                            name="curl",
                            ecosystem="rpm",
                        )
                    ]
                )
            ],
        ),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"curl": results})
    )

    stats = sync_flaw_affects_from_newcli(str(flaw.uuid))

    assert stats["marked_notaffected"] == 0
    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_status"] == "affected"
    assert affect.assist_meta["osv_version_checked"] == "7.61.1"
    assert affect.assist_meta["rpm_upper_bound"] == "8.22.0"


@pytest.mark.django_db
def test_engine_task_ranges_parent_build_by_bundled_version(
    monkeypatch, real_engine, mock_querier, result
):
    """End to end: a parent build is affected through its bundled copy
    (OSIDB-5947)."""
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
    results = [
        result(
            "hummingbird-1",
            "pkg:rpm/redhat/parent@9.0.0-1?arch=src",
            sources=[SimpleNamespace(dependencies=[_dep("1.0.0")])],
        ),
    ]
    monkeypatch.setattr(
        "apps.ace.tasks.NewtopiaQuerier", mock_querier({"widget": results})
    )

    sync_flaw_affects_from_newcli(str(flaw.uuid))

    affect = flaw.affects.get()
    assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
    assert affect.assist_meta["osv_version_checked"] == "1.0.0"
