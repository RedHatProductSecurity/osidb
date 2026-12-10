"""CVE JSON 5 affected-range normalization."""

import pytest

from collectors.cveorg.affected import (
    affected_to_upstream_purls,
    upsert_affected_from_record,
)
from osidb.models.flaw.upstream import UpstreamData
from osidb.tests.factories import FlawFactory

pytestmark = pytest.mark.unit


def _version(version="1.0", **fields):
    return {"version": version, "status": "affected", **fields}


def _product(name, *versions, **extra):
    return {"product": name, "versions": list(versions), **extra}


def _record(*products, adp=None):
    record = {"containers": {"cna": {"affected": list(products)}}}
    if adp is not None:
        record["containers"]["adp"] = [{"affected": list(adp)}]
    return record


def _events(record):
    entries = affected_to_upstream_purls(record)
    assert len(entries) == 1
    return entries[0]["ranges"][0]["events"]


@pytest.mark.parametrize(
    "version, events",
    [
        (
            _version(version="0", lessThan="3.0.9"),
            [{"introduced": "0"}, {"fixed": "3.0.9"}],
        ),
        (
            _version(version="1.0.0", lessThanOrEqual="1.2.0"),
            [{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}],
        ),
        (
            _version(),
            [{"introduced": "1.0"}, {"last_affected": "1.0"}],
        ),
        (
            _version(version="1.0", lessThan="*"),
            [{"introduced": "1.0"}],
        ),
        (
            _version(version="1.0", lessThan="2.*"),
            [{"introduced": "1.0"}, {"fixed": "3"}],
        ),
        (
            _version(version="1.2.0", lessThan="1.2.*"),
            [{"introduced": "1.2.0"}, {"fixed": "1.3"}],
        ),
        (
            _version(version="0", lessThanOrEqual="6.1.*"),
            [{"introduced": "0"}, {"fixed": "6.2"}],
        ),
        (
            _version(version="1.0", lessThanOrEqual="*"),
            [{"introduced": "1.0"}],
        ),
        (
            _version(version="1.0", lessThanOrEqual="v2.*"),
            [{"introduced": "1.0"}, {"last_affected": "v2.*"}],
        ),
    ],
)
def test_version_objects_become_osv_events(version, events):
    assert _events(_record(_product("demo", version))) == events


@pytest.mark.parametrize(
    "version",
    [
        _version(version="< 9.2.0845"),
        _version(version="26.2", lessThan="< 26.2.5"),
    ],
)
def test_range_expressions_are_not_version_bounds(version):
    assert affected_to_upstream_purls(_record(_product("demo", version))) == []


def test_range_expression_drops_the_whole_product():
    record = _record(
        _product(
            "openssl",
            _version(version="0", lessThan="3.0.9"),
            _version(version="< 3.1.5"),
        ),
        _product("curl", _version(version="7.0", lessThan="8.0")),
    )
    assert [entry["name"] for entry in affected_to_upstream_purls(record)] == ["curl"]

    implied = _product(
        "openssl",
        {"version": "0", "lessThan": "3.0.9"},
        {"version": "< 3.1.5"},
        defaultStatus="affected",
    )
    assert affected_to_upstream_purls(_record(implied)) == []


def test_cve_default_status_is_stored():
    listed = _product(
        "demo",
        _version(version="1.0", lessThan="2.0"),
        defaultStatus="Unaffected",
    )
    omitted = _product("curl", _version(version="1.0", lessThan="2.0"))
    entries = {
        entry["name"]: entry["cve_default_status"]
        for entry in affected_to_upstream_purls(_record(listed, omitted))
    }
    assert entries == {"demo": "unaffected", "curl": ""}


def test_explicit_unaffected_version_clears_affected_default():
    product = _product(
        "demo",
        _version(version="1.0"),
        _version(version="2.0", status="unaffected"),
        defaultStatus="affected",
    )
    entries = affected_to_upstream_purls(_record(product))
    assert len(entries) == 1
    assert entries[0]["ranges"][0]["events"] == [
        {"introduced": "1.0"},
        {"last_affected": "1.0"},
    ]
    assert entries[0]["cve_default_status"] == "unknown"


def test_unaffected_phrase_keeps_the_converted_range():
    record = _record(
        _product(
            "openssl",
            _version(version="0", lessThan="3.0.9"),
            _version(version="< 1.0.0", status="unaffected"),
        )
    )
    assert _events(record) == [{"introduced": "0"}, {"fixed": "3.0.9"}]


@pytest.mark.parametrize(
    "product",
    [
        _product(
            "demo",
            _version(version="n/a", lessThan="*"),
            defaultStatus="affected",
        ),
        _product(
            "demo",
            _version(version="n/a", lessThanOrEqual="*"),
            defaultStatus="affected",
        ),
        _product(
            "openssl",
            _version(version="3.0.9", status="unaffected"),
            defaultStatus="affected",
        ),
    ],
)
def test_unusable_affected_data_produces_no_range(product):
    assert affected_to_upstream_purls(_record(product)) == []


def test_cna_ranges_hide_adp_products():
    record = _record(
        _product("openssl", _version()),
        adp=[_product("other", _version(version="9.0"))],
    )
    entries = affected_to_upstream_purls(record)
    assert [entry["name"] for entry in entries] == ["openssl"]


def test_adp_is_used_when_cna_has_no_usable_range():
    record = _record(
        _product("openssl", _version(version="abc", versionType="git")),
        adp=[_product("curl", _version(version="8.0.0", lessThan="8.1.0"))],
    )
    entries = affected_to_upstream_purls(record)
    assert entries[0]["name"] == "curl"
    assert entries[0]["ranges"][0]["events"][-1] == {"fixed": "8.1.0"}


def test_platform_restricted_product_is_skipped():
    restricted = _product(
        "demo",
        _version(version="3", lessThan="4"),
        platforms=["Linux"],
    )
    sibling = _product("demo", _version(version="1", lessThan="2"))
    other = _product("curl", _version(version="1", lessThan="2"))
    entries = affected_to_upstream_purls(_record(restricted, sibling, other))
    assert [entry["name"] for entry in entries] == ["curl"]

    blank = _product(
        "openssl", _version(version="0", lessThan="3"), platforms=["", " "]
    )
    stored = affected_to_upstream_purls(_record(blank))
    assert stored[0]["name"] == "openssl"

    malformed = _product("demo", _version(version="1", lessThan="2"), platforms="Linux")
    assert affected_to_upstream_purls(_record(malformed)) == []


def test_package_name_and_product_are_both_kept():
    record = _record(
        {
            "packageName": "libssl",
            "product": "openssl",
            "versions": [_version(version="0", lessThan="3.0.9")],
        },
        _product("curl", _version(version="7.0", lessThan="8.0")),
    )
    entries = affected_to_upstream_purls(record)
    assert [(entry["name"], entry["product"]) for entry in entries] == [
        ("libssl", "openssl"),
        ("curl", ""),
    ]


def test_upsert_stores_ranges():
    flaw = FlawFactory(embargoed=False)
    upsert_affected_from_record(
        flaw.cve_id,
        _record(_product("openssl", _version(version="0", lessThan="3.0.9"))),
    )
    upstream = flaw.upstream_data.get(source=UpstreamData.Source.CVEORG)
    assert upstream.upstream_purls[0]["ranges"][0]["events"] == [
        {"introduced": "0"},
        {"fixed": "3.0.9"},
    ]
