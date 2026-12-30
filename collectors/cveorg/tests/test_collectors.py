import json
from datetime import timedelta
from unittest.mock import Mock

import pytest
from django.utils import timezone
from django.utils.timezone import datetime, make_aware
from jira.exceptions import JIRAError

from apps.taskman.service import JiraTaskmanQuerier
from collectors.cveorg.client import CVEorgAPIClient, CVEorgAPIError
from collectors.cveorg.collectors import CVEorgCollector, CVEorgCollectorException
from osidb.models import Flaw, Snippet, UpstreamData
from osidb.tests.factories import FlawFactory

pytestmark = pytest.mark.integration


class TestCVEorgCollector:
    @pytest.mark.vcr
    def test_collect_cveorg_records(self, mock_keywords, mock_repo):
        """
        Test that snippets and flaws are created correctly.
        """
        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        cc.collect()

        assert Snippet.objects.count() == 2
        assert Flaw.objects.count() == 2

        flaw1 = Flaw.objects.get(cve_id="CVE-2024-0181")
        snippet1 = Snippet.objects.get(external_id="CVE-2024-0181")
        assert flaw1
        assert snippet1
        assert snippet1.flaw == flaw1

        flaw2 = Flaw.objects.get(cve_id="CVE-2024-4923")
        snippet2 = Snippet.objects.get(external_id="CVE-2024-4923")
        assert flaw2
        assert snippet2
        assert snippet2.flaw == flaw2

    def test_collect_cveorg_record_when_flaw_exists(self, mock_keywords, mock_repo):
        """
        Test that only a snippet is created when a flaw already exists.
        """
        flaw = FlawFactory(cve_id="CVE-2024-4923")
        assert Flaw.objects.count() == 1
        assert Snippet.objects.count() == 0

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = make_aware(datetime(2024, 5, 1))
        cc.collect()

        assert Snippet.objects.count() == 1
        assert Flaw.objects.count() == 1

        snippet = Snippet.objects.first()
        assert snippet.flaw == flaw

    def test_update_mitre_cve_description_for_existing_flaw(
        self, mock_keywords, mock_repo
    ):
        """
        Test that mitre_cve_description is correctly updated for existing flaws
        when the collector processes CVE data.
        """

        flaw = FlawFactory(cve_id="CVE-2024-4923")
        assert flaw.mitre_cve_description == ""

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = make_aware(datetime(2024, 5, 1))
        cc.collect()

        snippet = Snippet.objects.get(external_id="CVE-2024-4923")
        expected_description = snippet.content["mitre_cve_description"]

        flaw.refresh_from_db()

        assert flaw.mitre_cve_description == expected_description, (
            f"Expected: {expected_description}\nGot: {flaw.mitre_cve_description}"
        )

    def test_ignored_cveorg_records(self, mock_keywords, mock_repo):
        """
        Test that snippets and flaws are not created when they do not comply with rules.
        """
        # skip creation of flaw complying with rules
        FlawFactory(cve_id="CVE-2024-4923")
        assert Flaw.objects.count() == 1

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = make_aware(datetime(2024, 1, 20))
        cc.collect()

        assert Flaw.objects.count() == 1
        assert Flaw.objects.get(cve_id="CVE-2024-4923")

        assert not Flaw.objects.filter(cve_id="CVE-2024-0181")  # historical data
        assert not Flaw.objects.filter(cve_id="CVE-2024-0203")  # not passing keywords
        assert not Flaw.objects.filter(cve_id="CVE-2024-1087")  # rejected flaw

    def test_ignored_cve_with_blocked_cna_assignerid(self, mock_keywords, mock_repo):
        """
        Test that snippets and flaws are not created when the assigning cna is blocked by ps_constants
        """
        cve_id = "CVE-2018-9208"

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        cc.collect_cve(cve_id)

        assert Flaw.objects.count() == 0

    @pytest.mark.vcr
    @pytest.mark.default_cassette(
        "TestCVEorgCollector.test_collect_cveorg_records.yaml"
    )
    def test_ignored_cve_with_blocked_cna_assignerid_for_collect(
        self, mock_keywords, mock_repo, monkeypatch, repo_path
    ):
        """
        Test that snippets and flaws are not created when the assigning cna is blocked by ps_constants
        """
        cc = CVEorgCollector()
        records = []
        for cve in ("CVE-2024-0181", "CVE-2018-9208"):
            with open(f"{repo_path}/{cve}.json") as f:
                records.append(json.load(f))
        monkeypatch.setattr(
            CVEorgAPIClient, "search", lambda self, start, end: iter(records)
        )
        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        cc.collect()

        assert Flaw.objects.count() == 1

    @pytest.mark.vcr
    @pytest.mark.default_cassette(
        "TestCVEorgCollector.test_collect_cveorg_records.yaml"
    )
    def test_collect_cveorg_record(self, mock_keywords, mock_repo):
        """
        Test that snippet and flaw for a given cve are created correctly.
        """
        cve_id = "CVE-2024-0181"

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        result = cc.collect_cve(cve_id)

        assert Snippet.objects.count() == 1
        assert Flaw.objects.count() == 1

        flaw = Flaw.objects.get(cve_id=cve_id)
        snippet = Snippet.objects.get(external_id=cve_id)
        assert flaw
        assert snippet
        assert snippet.flaw == flaw
        assert result == f"Flaw for {cve_id} was created successfully."
        upstream = flaw.upstream_data.get(source=UpstreamData.Source.CVEORG)
        assert (
            upstream.upstream_purls[0]["name"] == "Nueva Ecija Engineer Online Portal"
        )
        assert upstream.upstream_purls[0]["ranges"][0]["events"] == [
            {"introduced": "1.0"},
            {"last_affected": "1.0"},
        ]

    def test_collect_does_not_advance_on_api_failure(self, mock_keywords, monkeypatch):
        def failing_search(self, start, end):
            raise CVEorgAPIError("API down")
            yield

        monkeypatch.setattr(CVEorgAPIClient, "search", failing_search)
        monkeypatch.setattr(CVEorgAPIClient, "is_ready", lambda self: True)
        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        store = Mock()
        monkeypatch.setattr(cc, "store", store)
        with pytest.raises(CVEorgCollectorException, match="API down"):
            cc.collect()
        store.assert_not_called()

    def test_collect_skips_when_api_not_ready(self, mock_keywords, monkeypatch):
        search = Mock()
        monkeypatch.setattr(CVEorgAPIClient, "is_ready", lambda self: False)
        monkeypatch.setattr(CVEorgAPIClient, "search", search)
        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        store = Mock()
        monkeypatch.setattr(cc, "store", store)
        with pytest.raises(CVEorgCollectorException, match="not ready"):
            cc.collect()
        search.assert_not_called()
        store.assert_not_called()

    def test_collect_catches_up_in_daily_slices(self, monkeypatch):
        """
        Test that a gap of several days is collected in 1-day slices and that
        progress is stored after each slice.
        """
        calls = []

        def search(self, start, end):
            calls.append((start, end))
            return iter([])

        monkeypatch.setattr(CVEorgAPIClient, "is_ready", lambda self: True)
        monkeypatch.setattr(CVEorgAPIClient, "search", search)
        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None
        cc.metadata.updated_until_dt = timezone.now() - timedelta(days=3)
        store = Mock()
        monkeypatch.setattr(cc, "store", store)
        cc.collect()
        assert len(calls) == 4
        assert all(calls[i][1] == calls[i + 1][0] for i in range(len(calls) - 1))
        stored = [c.kwargs["updated_until_dt"] for c in store.call_args_list]
        assert stored == [end for _, end in calls]

    def test_collect_cve_rejects_combined_ids(self, mock_keywords):
        cc = CVEorgCollector()
        with pytest.raises(CVEorgCollectorException):
            cc.collect_cve("CVE-2024-0181,CVE-2024-4923")


class TestCVEorgCollectorException:
    def test_atomicity(self, monkeypatch, mock_keywords, mock_repo):
        """
        Test that flaw and snippet are not created if any error occurs during the flaw creation.
        """

        def mock_create_or_update_task(self, flaw):
            raise JIRAError(status_code=401)

        monkeypatch.setattr(
            JiraTaskmanQuerier, "create_or_update_task", mock_create_or_update_task
        )

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = make_aware(datetime(2024, 5, 1))

        with pytest.raises(CVEorgCollectorException):
            cc.collect()

        assert Snippet.objects.all().count() == 0
        assert Flaw.objects.all().count() == 0
