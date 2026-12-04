import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from apps.ace.tasks import HAS_LIB_NEWTOPIA
from osidb.tests.factories import PsUpdateStreamFactory


def _result(
    ps_update_stream: str,
    purl: str,
    *,
    sources=None,
    build_nvr=None,
    build_name=None,
) -> SimpleNamespace:
    """Minimal stand-in for NewcliBuildResult / NewcliDepResult."""
    return SimpleNamespace(
        ps_update_stream=ps_update_stream,
        purls=[purl],
        sources=sources,
        build_nvr=build_nvr,
        build_name=build_name,
    )


@pytest.fixture
def result():
    """Return the _result factory so tests can call ``result(stream, purl)``."""
    return _result


def _make_mock_querier(results_by_component: dict) -> MagicMock:
    """Return a NewtopiaQuerier mock whose .search().filter().exclude().all() returns
    the list mapped to each component key in *results_by_component*."""

    def _search(terms, **kwargs):
        component = terms[0]
        qs = MagicMock()
        filtered_qs = MagicMock()
        filtered_qs.all.return_value = results_by_component.get(component, [])
        # Chain filter/exclude so build_type then products still returns this list.
        filtered_qs.filter.return_value = filtered_qs
        filtered_qs.exclude.return_value = filtered_qs
        filtered_qs.deduplicate.return_value = filtered_qs
        qs.filter.return_value = filtered_qs
        return qs

    querier = MagicMock()
    querier.return_value.search.side_effect = _search
    return querier


@pytest.fixture
def urllib3_results():
    return [
        _result(
            "hummingbird-1",
            "pkg:oci/python-cryptography?repository_url=registry.redhat.io/python-cryptography",
        ),
        _result(
            "hummingbird-1",
            "pkg:oci/python-jsonschema?repository_url=registry.redhat.io/python-jsonschema",
        ),
        _result(
            "hummingbird-1",
            "pkg:oci/python-jsonschema-specifications?repository_url=registry.redhat.io/python-jsonschema-specifications",
        ),
        _result(
            "hummingbird-1",
            "pkg:oci/python-sentry-sdk?repository_url=registry.redhat.io/python-sentry-sdk",
        ),
        _result(
            "hummingbird-1",
            "pkg:oci/python3.11?repository_url=registry.redhat.io/python3.11",
        ),
    ]


@pytest.fixture
def openssl_results():
    return [
        _result(
            "hummingbird-1",
            "pkg:oci/python-cryptography?repository_url=registry.redhat.io/python-cryptography",
        ),
    ]


@pytest.fixture
def ostree_results():
    return [
        _result("hummingbird-1", "pkg:rpm/redhat/ostree@2026.1-2.hum1?arch=src"),
        _result("hummingbird-1", "pkg:rpm/redhat/bootc@1.14.0-0.1.1.hum1?arch=src"),
    ]


@pytest.fixture
def openssl_multi_results():
    return [
        _result("hummingbird-1", "pkg:rpm/redhat/openssl@3.5.6-0.1.hum1?arch=src"),
        _result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.1-7.el9_7?arch=src"),
        _result("rhel-9.8.z", "pkg:rpm/redhat/openssl@3.5.5-1.el9?arch=src"),
        _result("rhel-8.8.0.z", "pkg:rpm/redhat/openssl@1.1.1k-15.el8_6?arch=src"),
        _result("hummingbird-1", "pkg:rpm/redhat/bootc@1.14.0-0.1.1.hum1?arch=src"),
        _result("hummingbird-1", "pkg:rpm/redhat/chunkah@0.4.0-1.hum1?arch=src"),
    ]


@pytest.fixture
def mock_querier():
    """Factory fixture: call with a results-by-component dict to get a
    NewtopiaQuerier mock whose .search().filter().all() returns the right list."""
    return _make_mock_querier


@pytest.fixture
def ace_enabled(monkeypatch):
    """Patch HAS_LIB_NEWTOPIA=True so the task does not short-circuit.

    The ranging helpers compare versions with functions imported from
    lib_newtopia (>= 1.2.0). When the library is not installed those tests
    cannot run the task, so they are skipped.
    """
    if not HAS_LIB_NEWTOPIA:
        pytest.skip("lib_newtopia (>= 1.2.0) not installed")
    monkeypatch.setattr("apps.ace.tasks.HAS_LIB_NEWTOPIA", True)
    monkeypatch.setattr(
        "apps.ace.tasks._is_strict_package", lambda *_args, **_kwargs: True
    )


@pytest.fixture
def upstream_purls_openssl_rpm():
    """OSV upstream_purls entry for openssl (RPM ecosystem, fixed at 3.0.9)."""
    return [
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
    ]


@pytest.fixture
def upstream_purls_mistune_pypi():
    """OSV upstream_purls entry for mistune (PyPI ecosystem, fixed at 3.3.0)."""
    return [
        {
            "purl": "pkg:pypi/mistune",
            "name": "mistune",
            "ecosystem": "PyPI",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.3.0"}],
                }
            ],
            "versions": [],
        }
    ]


@pytest.fixture
def upstream_purls_nuget():
    """OSV upstream_purls entry for Magick.NET (NuGet ecosystem, fixed at 14.10.3)."""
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
        }
    ]


@pytest.fixture
def chromium_streams(db):
    """Create PsUpdateStream records needed by the Chromium workflow."""
    PsUpdateStreamFactory(name="fedora-all")
    PsUpdateStreamFactory(name="epel-all")


@pytest.fixture
def cve_2026_64189_osv_payload():
    """
    Complete OSV payload for CVE-2026-64189 (Linux kernel purl-less entry).
    Fetched from https://api.osv.dev/v1/vulns/CVE-2026-64189
    """
    fixture_path = Path(__file__).parent / "fixtures" / "cve-2026-64189-osv.json"
    with open(fixture_path) as f:
        return json.load(f)
