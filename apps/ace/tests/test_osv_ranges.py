"""Tests for apps.ace.osv_ranges."""

import pytest

from apps.ace.osv_ranges import (
    PackageInfo,
    entry_to_package_info,
    match_component_to_upstream,
    resolve_fix_bounds,
)

pytestmark = pytest.mark.unit


# ── entry_to_package_info ─────────────────────────────────────────────────


def test_entry_to_package_info_basic():
    entry = {
        "purl": "pkg:nuget/Magick.NET-Q16-AnyCPU",
        "name": "Magick.NET-Q16-AnyCPU",
        "ecosystem": "NuGet",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "14.10.3"}],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.name == "Magick.NET-Q16-AnyCPU"
    assert info.ecosystem == "nuget"
    assert info.introduced == "0"
    assert info.fixed == "14.10.3"
    assert info.last_affected == ""


def test_entry_to_package_info_last_affected():
    entry = {
        "purl": "pkg:pypi/vllm",
        "name": "vllm",
        "ecosystem": "PyPI",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0.1.0"}, {"last_affected": "0.10.65"}],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.introduced == "0.1.0"
    assert info.fixed == ""
    assert info.last_affected == "0.10.65"


def test_entry_to_package_info_git_range_skipped():
    # GIT ranges must be ignored — no meaningful version bounds
    entry = {
        "purl": "pkg:golang/example.com/foo",
        "name": "foo",
        "ecosystem": "Go",
        "ranges": [
            {
                "type": "GIT",
                "events": [{"introduced": "abc123"}, {"fixed": "def456"}],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.introduced == ""
    assert info.fixed == ""


def test_entry_to_package_info_empty_ranges():
    entry = {
        "purl": "pkg:rpm/redhat/openssl",
        "name": "openssl",
        "ecosystem": "Linux",
        "ranges": [],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.affected_range() is None


# ── PackageInfo.affected_range ─────────────────────────────────────────────


def test_affected_range_introduced_zero_fixed():
    info = PackageInfo(
        name="x",
        ecosystem="nuget",
        purl="",
        introduced="0",
        fixed="14.10.3",
        last_affected="",
    )
    assert info.affected_range() == "< 14.10.3"


def test_affected_range_introduced_nonzero_fixed():
    info = PackageInfo(
        name="x",
        ecosystem="maven",
        purl="",
        introduced="2.0-b9",
        fixed="2.15.0",
        last_affected="",
    )
    assert info.affected_range() == ">= 2.0-b9, < 2.15.0"


def test_affected_range_last_affected():
    info = PackageInfo(
        name="x",
        ecosystem="pypi",
        purl="",
        introduced="0.1.0",
        fixed="",
        last_affected="0.10.65",
    )
    assert info.affected_range() == ">= 0.1.0, <= 0.10.65"


def test_affected_range_no_events():
    info = PackageInfo(
        name="x", ecosystem="rpm", purl="", introduced="", fixed="", last_affected=""
    )
    assert info.affected_range() is None


# ── resolve_fix_bounds (RPM upper-bound policy, OSIDB-5953) ──────────────────


def _pkg_info_from_events(events: list[dict], ranges=None) -> PackageInfo:
    return entry_to_package_info(
        {
            "purl": "pkg:generic/curl",
            "name": "curl",
            "ecosystem": "Linux",
            "ranges": ranges
            if ranges is not None
            else [{"type": "ECOSYSTEM", "events": events}],
            "versions": [],
        }
    )


def test_fix_bounds_single_introduced_fixed_group():
    """One introduced→fixed pair gives one trustworthy fix boundary."""
    bounds = resolve_fix_bounds(
        _pkg_info_from_events([{"introduced": "7.75.0"}, {"fixed": "8.22.0"}])
    )
    assert bounds.versions == ("8.22.0",)
    assert bounds.all_bounded


def test_fix_bounds_introduced_zero():
    """A zero introduction still leaves the fix boundary applicable."""
    bounds = resolve_fix_bounds(
        _pkg_info_from_events([{"introduced": "0"}, {"fixed": "3.0.9"}])
    )
    assert bounds.versions == ("3.0.9",)
    assert bounds.all_bounded


def test_fix_bounds_dedupe_of_repeated_interval():
    """SEMVER and ECOSYSTEM restating the same interval are one boundary."""
    info = _pkg_info_from_events(
        [],
        ranges=[
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
        ],
    )
    bounds = resolve_fix_bounds(info)
    assert bounds.versions == ("2.0.0",)
    assert bounds.all_bounded


def test_fix_bounds_same_fixed_twice_with_different_introductions():
    """Overlapping groups that share one fix version still trust that fix."""
    info = _pkg_info_from_events(
        [],
        ranges=[
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "1.5"}, {"fixed": "2.0.0"}],
            },
        ],
    )
    bounds = resolve_fix_bounds(info)
    assert bounds.versions == ("2.0.0",)
    assert bounds.all_bounded


def test_fix_bounds_disjoint_fixes():
    """Two distinct fix versions identify disjoint release branches: the
    policy uses both, below-every vs at-or-above-every."""
    info = _pkg_info_from_events(
        [],
        ranges=[
            {
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "2.15.0"},
                    {"fixed": "2.18.6"},
                    {"introduced": "2.19.0"},
                    {"fixed": "2.21.1"},
                ],
            }
        ],
    )
    bounds = resolve_fix_bounds(info)
    assert bounds.versions == ("2.18.6", "2.21.1")
    assert bounds.all_bounded


def test_fix_bounds_fixed_plus_open_ended_group():
    """An open-ended group is not covered by the other group's fix: without
    all groups bounded nothing at or above the known fixes is conclusive."""
    info = _pkg_info_from_events(
        [],
        ranges=[
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "3.0.0"}]},
        ],
    )
    bounds = resolve_fix_bounds(info)
    assert bounds.versions == ("2.0.0",)
    assert not bounds.all_bounded


def test_fix_bounds_fixed_plus_last_affected_group():
    """A ``last_affected`` group carries no first-fixed version either."""
    info = _pkg_info_from_events(
        [],
        ranges=[
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "3.0.0"}, {"last_affected": "3.5.0"}],
            },
        ],
    )
    bounds = resolve_fix_bounds(info)
    assert bounds.versions == ("2.0.0",)
    assert not bounds.all_bounded


def test_fix_bounds_introduced_only_has_no_fix():
    """An open-ended range (no fix released yet) has no fix boundary to trust."""
    bounds = resolve_fix_bounds(_pkg_info_from_events([{"introduced": "7.75.0"}]))
    assert bounds.versions == ()
    assert not bounds.all_bounded


def test_fix_bounds_last_affected_is_not_a_first_fixed():
    """``last_affected`` does not identify the first fixed version: the
    version after it is not necessarily fixed."""
    bounds = resolve_fix_bounds(
        _pkg_info_from_events([{"introduced": "0.1.0"}, {"last_affected": "0.10.65"}])
    )
    assert bounds.versions == ()
    assert not bounds.all_bounded


def test_fix_bounds_legacy_single_range_fields():
    """The legacy single-range fallback fields resolve like one group."""
    bounds = resolve_fix_bounds(
        PackageInfo(
            name="x",
            ecosystem="generic",
            purl="",
            introduced="7.75.0",
            fixed="8.22.0",
            last_affected="",
        )
    )
    assert bounds.versions == ("8.22.0",)
    assert bounds.all_bounded


def test_fix_bounds_merged_entries_share_one_fix():
    """match_component_to_upstream merges matching entries; shared fix wins."""
    upstream_purls = [
        {
            "purl": "pkg:generic/curl",
            "name": "curl",
            "ecosystem": "Linux",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "8.22.0"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:generic/curl",
            "name": "curl",
            "ecosystem": "Linux",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "7.9"}, {"fixed": "8.22.0"}],
                }
            ],
            "versions": [],
        },
    ]
    merged = match_component_to_upstream("curl", upstream_purls)
    assert merged is not None
    bounds = resolve_fix_bounds(merged)
    assert bounds.versions == ("8.22.0",)
    assert bounds.all_bounded


# ── match_component_to_upstream ───────────────────────────────────────────────


def _make_upstream_purls():
    return [
        {
            "purl": "pkg:nuget/Magick.NET-Q16-AnyCPU",
            "name": "Magick.NET-Q16-AnyCPU",
            "ecosystem": "NuGet",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "14.10.3"}],
                }
            ],
            "versions": [],
        },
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
        },
    ]


def test_match_by_name_exact():
    result = match_component_to_upstream("openssl", _make_upstream_purls())
    assert result is not None
    assert result.name == "openssl"
    assert result.fixed == "3.0.9"


def test_match_by_name_case_insensitive():
    result = match_component_to_upstream("OpenSSL", _make_upstream_purls())
    assert result is not None
    assert result.name == "openssl"


def _named_entry(name, fixed, product="", introduced="0"):
    result = {
        "name": name,
        "ecosystem": "generic",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": introduced}, {"fixed": fixed}],
            }
        ],
        "versions": [],
    }
    if product:
        result["product"] = product
    return result


def test_package_name_is_preferred_when_it_differs_from_product():
    entries = [
        _named_entry("libssl", "3.0.9", "openssl"),
        _named_entry("openssl", "9.9.9"),
    ]
    result = match_component_to_upstream("openssl", entries)
    assert result is not None
    assert result.fixed == "9.9.9"
    display_name = _named_entry("NGINX Open Source", "1.2.3")
    assert match_component_to_upstream("nginx", [display_name]) is None


def test_match_by_purl_name():
    upstream_purls = _make_upstream_purls()
    upstream_purls[0]["name"] = "different-display-name"
    result = match_component_to_upstream("Magick.NET-Q16-AnyCPU", upstream_purls)
    assert result is not None
    assert result.fixed == "14.10.3"


def test_no_match_returns_none():
    result = match_component_to_upstream("nonexistent-package", _make_upstream_purls())
    assert result is None


def test_empty_upstream_purls_returns_none():
    result = match_component_to_upstream("openssl", [])
    assert result is None


def test_empty_component_returns_none():
    result = match_component_to_upstream("", _make_upstream_purls())
    assert result is None


# ── match_component_to_upstream ecosystem filtering ─────────────────────────


def _make_multi_ecosystem_purls():
    return [
        {
            "purl": "pkg:npm/redis",
            "name": "redis",
            "ecosystem": "npm",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "5.0.0"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:pypi/redis",
            "name": "redis",
            "ecosystem": "PyPI",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "4.0.0"}],
                }
            ],
            "versions": [],
        },
    ]


def test_match_filters_by_ecosystem():
    purls = _make_multi_ecosystem_purls()
    npm_result = match_component_to_upstream("redis", purls, ecosystem="npm")
    assert npm_result is not None
    assert npm_result.fixed == "5.0.0"

    pypi_result = match_component_to_upstream("redis", purls, ecosystem="pypi")
    assert pypi_result is not None
    assert pypi_result.fixed == "4.0.0"


def test_match_no_ecosystem_returns_first():
    purls = _make_multi_ecosystem_purls()
    result = match_component_to_upstream("redis", purls)
    assert result is not None
    assert result.fixed == "5.0.0"


def test_match_unknown_ecosystem_returns_none():
    purls = _make_multi_ecosystem_purls()
    result = match_component_to_upstream("redis", purls, ecosystem="maven")
    assert result is None


# ── match_component_to_upstream purl-less entries ────────────────────────────


def test_match_purl_less_entry_by_name():
    """Purl-less entry with name+ecosystem matches by name without ecosystem filter."""
    purls = [
        {
            "purl": "",
            "name": "Kernel",
            "ecosystem": "Linux",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "6.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    result = match_component_to_upstream("kernel", purls)
    assert result is not None
    assert result.name == "Kernel"
    assert result.ecosystem == "generic"
    assert result.fixed == "6.0.0"


def test_match_purl_less_entry_with_ecosystem_filter():
    """Purl-less entry with ecosystem matches when OSV ecosystem maps to filter."""
    purls = [
        {
            "purl": "",
            "name": "Kernel",
            "ecosystem": "Linux",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "6.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    # OSV ecosystem "Linux" maps to "generic" in OSV_ECOSYSTEM_MAP
    result = match_component_to_upstream("kernel", purls, ecosystem="generic")
    assert result is not None
    assert result.ecosystem == "generic"


def test_match_purl_less_entry_wrong_ecosystem():
    """Purl-less entry is skipped when mapped ecosystem doesn't match filter."""
    purls = [
        {
            "purl": "",
            "name": "Kernel",
            "ecosystem": "Linux",
            "ranges": [],
            "versions": [],
        }
    ]
    result = match_component_to_upstream("kernel", purls, ecosystem="npm")
    assert result is None


def test_entry_to_package_info_purl_less():
    """Purl-less entry correctly extracts name, ecosystem, and ranges."""
    entry = {
        "purl": "",
        "name": "Kernel",
        "ecosystem": "Linux",
        "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.0.0"}]}
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.name == "Kernel"
    assert info.ecosystem == "generic"
    assert info.purl == ""
    assert info.introduced == "0"
    assert info.fixed == "6.0.0"


# ── Disjoint range support (OSIDB-5343) ──────────────────────────────────────


def test_entry_disjoint_ranges_within_single_entry():
    """
    A single upstream_purls entry with multiple introduced/fixed pairs
    in its events list must produce OR groups.

    jackson-core example: events=[introduced:2.15.0, fixed:2.18.6,
    introduced:2.19.0, fixed:2.21.1] → ">= 2.15.0, < 2.18.6 || >= 2.19.0, < 2.21.1"
    """
    entry = {
        "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
        "name": "jackson-core",
        "ecosystem": "Maven",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "2.15.0"},
                    {"fixed": "2.18.6"},
                    {"introduced": "2.19.0"},
                    {"fixed": "2.21.1"},
                ],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.affected_range() == ">= 2.15.0, < 2.18.6 || >= 2.19.0, < 2.21.1"


def test_entry_single_range_no_or_groups():
    """A single introduced/fixed pair should not produce OR groups."""
    entry = {
        "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
        "name": "jackson-core",
        "ecosystem": "Maven",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "2.18.6"}],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert len(info.range_groups) == 1
    assert info.affected_range() == "< 2.18.6"


def test_match_merges_disjoint_entries():
    """
    When multiple upstream_purls entries match the same component name,
    their ranges must be merged with OR groups.

    This is the jackson-core CVE-2026-18401 scenario: three separate
    affected[] blocks produce three upstream_purls entries.
    """
    upstream_purls = [
        {
            "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
            "name": "jackson-core",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.15.0"}, {"fixed": "2.18.6"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
            "name": "jackson-core",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.19.0"}, {"fixed": "2.21.1"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:maven/tools.jackson.core/jackson-core",
            "name": "jackson-core",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "3.0.0"}, {"fixed": "3.1.0"}],
                }
            ],
            "versions": [],
        },
    ]
    result = match_component_to_upstream("jackson-core", upstream_purls)
    assert result is not None
    range_str = result.affected_range()
    assert ">= 2.15.0, < 2.18.6" in range_str
    assert ">= 2.19.0, < 2.21.1" in range_str
    assert ">= 3.0.0, < 3.1.0" in range_str
    assert "||" in range_str


def test_match_disjoint_version_outside_all_ranges():
    """
    A version outside all disjoint ranges is NOT_AFFECTED (comparison itself
    is covered against the real engine in test_version_engine.py).
    """
    upstream_purls = [
        {
            "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
            "name": "jackson-core",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.15.0"}, {"fixed": "2.18.6"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core",
            "name": "jackson-core",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.19.0"}, {"fixed": "2.21.1"}],
                }
            ],
            "versions": [],
        },
    ]
    info = match_component_to_upstream("jackson-core", upstream_purls)
    range_str = info.affected_range()
    assert ">= 2.15.0, < 2.18.6" in range_str
    assert ">= 2.19.0, < 2.21.1" in range_str
    assert "||" in range_str


def test_entry_introduced_only_no_fix():
    """
    An entry with only 'introduced' and no 'fixed' or 'last_affected' represents
    an open-ended range (no fix released yet).  It must produce '>= introduced'
    and not be silently dropped.
    """
    entry = {
        "purl": "pkg:pypi/some-lib",
        "name": "some-lib",
        "ecosystem": "PyPI",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "2.15.0"}],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.affected_range() == ">= 2.15.0"


def test_match_merges_introduced_only_entry():
    """
    When merging multiple matching entries, an entry with only 'introduced'
    (no fix released) must be included in the merged range groups.
    """
    upstream_purls = [
        {
            "purl": "pkg:maven/com.example/mylib",
            "name": "mylib",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:maven/com.example/mylib",
            "name": "mylib",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.0.0"}],
                }
            ],
            "versions": [],
        },
    ]
    info = match_component_to_upstream("mylib", upstream_purls)
    assert info is not None
    range_str = info.affected_range()
    assert ">= 1.0.0, < 1.2.0" in range_str
    assert ">= 2.0.0" in range_str
    assert "||" in range_str


def test_unbounded_range_group_not_filtered():
    """
    An entry with introduced=0 and no fixed/last_affected represents
    'all versions affected'.  to_expr() must return '>= 0' (not None)
    so that affected_range() does not silently drop it.
    """
    entry = {
        "purl": "pkg:pypi/vuln-lib",
        "name": "vuln-lib",
        "ecosystem": "PyPI",
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}],
            }
        ],
        "versions": [],
    }
    info = entry_to_package_info(entry)
    assert info.affected_range() == ">= 0"


def test_merge_unbounded_with_bounded_range():
    """
    When merging an unbounded entry (introduced=0, no fix) with a bounded
    entry, the merged range must keep both groups: the unbounded one
    covers all versions (comparison is covered in test_version_engine.py).
    """
    upstream_purls = [
        {
            "purl": "pkg:pypi/vuln-lib",
            "name": "vuln-lib",
            "ecosystem": "PyPI",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:pypi/vuln-lib",
            "name": "vuln-lib",
            "ecosystem": "PyPI",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.0.0"}, {"fixed": "2.5.0"}],
                }
            ],
            "versions": [],
        },
    ]
    info = match_component_to_upstream("vuln-lib", upstream_purls)
    assert info is not None
    range_str = info.affected_range()
    assert ">= 0" in range_str
    assert ">= 2.0.0, < 2.5.0" in range_str


def test_match_mixed_ecosystems_not_merged():
    """
    When ecosystem is not specified, same-name entries from different ecosystems
    must not be merged together — only entries matching the first match's
    ecosystem are included, so version comparison uses the correct algorithm.
    """
    upstream_purls = [
        {
            "purl": "pkg:maven/com.example/demo",
            "name": "demo",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "3.0"}, {"fixed": "4.0"}],
                }
            ],
            "versions": [],
        },
        {
            "purl": "pkg:npm/demo",
            "name": "demo",
            "ecosystem": "npm",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "1.0"}],
                }
            ],
            "versions": [],
        },
    ]
    info = match_component_to_upstream("demo", upstream_purls)
    assert info is not None
    # Only the first ecosystem (Maven) entries should be included
    assert info.ecosystem == "maven"
    assert "||" not in (info.affected_range() or "")


# ── richer name matching ─────────────────────────────────────────────────────


def _go_chi_entry(name="github.com/go-chi/chi/v5"):
    return {
        "purl": f"pkg:golang/{name}",
        "name": name,
        "ecosystem": "Go",
        "ranges": [
            {
                "type": "SEMVER",
                "events": [{"introduced": "0"}, {"fixed": "5.2.2"}],
            }
        ],
        "versions": [],
    }


def test_match_go_major_version_path():
    purls = [_go_chi_entry()]
    assert (
        match_component_to_upstream("github.com/go-chi/chi", purls, fuzzy=True).fixed
        == "5.2.2"
    )
    assert (
        match_component_to_upstream("github.com/go-chi/chi/v5", purls, fuzzy=True).fixed
        == "5.2.2"
    )


def test_match_rejects_conflicting_go_majors():
    """Explicit /vN majors that disagree are different modules (Aegis lockstep)."""
    purls = [
        {
            "name": "example.com/mod/v2",
            "ecosystem": "Go",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert match_component_to_upstream("example.com/mod/v3", purls, fuzzy=True) is None
    assert (
        match_component_to_upstream("example.com/mod", purls, fuzzy=True).fixed
        == "2.0.0"
    )


def test_match_short_seed_against_module_path():
    purls = [
        {
            "name": "go.mongodb.org/mongo-driver/v2",
            "ecosystem": "Go",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "2.1.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert (
        match_component_to_upstream("mongo-driver", purls, fuzzy=True).fixed == "2.1.0"
    )


def test_match_does_not_alias_parent_child_paths():
    purls = [
        {
            "name": "example.com/project",
            "ecosystem": "Go",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert (
        match_component_to_upstream("example.com/project/plugin", purls, fuzzy=True)
        is None
    )
    purls[0]["name"] = "example.com/project/plugin"
    assert match_component_to_upstream("example.com/project", purls, fuzzy=True) is None


def test_match_does_not_alias_scoped_npm_to_unscoped():
    """Scoped npm packages are not shortened to an unscoped namesake."""
    purls = [
        {
            "name": "@xmldom/xmldom",
            "ecosystem": "npm",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "0.9.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert match_component_to_upstream("xmldom", purls, fuzzy=True) is None
    assert (
        match_component_to_upstream("@xmldom/xmldom", purls, fuzzy=True).fixed
        == "0.9.0"
    )


def test_match_reverse_short_name_only_for_go():
    """A short OSV name covers a module-path seed only when the record is Go."""
    npm_purls = [
        {
            "name": "bridge",
            "ecosystem": "npm",
            "purl": "pkg:npm/bridge",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert (
        match_component_to_upstream("example.com/acme/bridge", npm_purls, fuzzy=True)
        is None
    )

    go_purls = [
        {
            "name": "bridge",
            "ecosystem": "Go",
            "purl": "pkg:golang/example.com/acme/bridge",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "1.2.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert (
        match_component_to_upstream(
            "example.com/acme/bridge", go_purls, fuzzy=True
        ).fixed
        == "1.2.0"
    )

    # Forward short-seed alias still matches a full Go module entry name.
    forward_purls = [
        {
            "name": "example.com/acme/bridge",
            "ecosystem": "Go",
            "purl": "pkg:golang/example.com/acme/bridge",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert (
        match_component_to_upstream("bridge", forward_purls, fuzzy=True).fixed
        == "2.0.0"
    )


def test_match_maven_colon_vs_slash_and_artifact():
    purls = [
        {
            "name": "com.example:foo",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "1.2.3"}],
                }
            ],
            "versions": [],
        }
    ]
    assert (
        match_component_to_upstream("com.example/foo", purls, fuzzy=True).fixed
        == "1.2.3"
    )
    assert match_component_to_upstream("foo", purls, fuzzy=True).fixed == "1.2.3"


def test_match_by_product_alias():
    purls = [
        {
            "name": "libssl",
            "product": "openssl",
            "ecosystem": "generic",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.0.9"}],
                }
            ],
            "versions": [],
        }
    ]
    assert match_component_to_upstream("openssl", purls, fuzzy=True).fixed == "3.0.9"
    assert match_component_to_upstream("libssl", purls, fuzzy=True).fixed == "3.0.9"


def test_match_default_path_rejects_fuzzy_aliases():
    """Component-path matching stays exact; fuzzy aliases need fuzzy=True.

    PURL ``name`` equality remains allowed on the exact path (master behavior),
    so short-seed negatives use name-only entries without a matching PURL name.
    """
    go_purls = [
        {
            "name": "example.com/acme/bridge",
            "ecosystem": "Go",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                }
            ],
            "versions": [],
        }
    ]
    assert match_component_to_upstream("bridge", go_purls) is None
    assert match_component_to_upstream("bridge", go_purls, fuzzy=True).fixed == "2.0.0"
    assert (
        match_component_to_upstream("github.com/go-chi/chi", [_go_chi_entry()]) is None
    )

    maven_purls = [
        {
            "name": "com.example:foo",
            "ecosystem": "Maven",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "1.2.3"}],
                }
            ],
            "versions": [],
        }
    ]
    assert match_component_to_upstream("com.example/foo", maven_purls) is None
    assert match_component_to_upstream("foo", maven_purls) is None

    product_purls = [
        {
            "name": "libssl",
            "product": "openssl",
            "ecosystem": "generic",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.0.9"}],
                }
            ],
            "versions": [],
        }
    ]
    assert match_component_to_upstream("openssl", product_purls) is None
    assert match_component_to_upstream("libssl", product_purls).fixed == "3.0.9"
