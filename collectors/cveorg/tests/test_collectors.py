import logging
from pathlib import Path
from unittest.mock import Mock

import pytest
from django.core.management import call_command
from django.utils import timezone
from django.utils.timezone import datetime, make_aware
from jira.exceptions import JIRAError

from apps.taskman.service import JiraTaskmanQuerier
from collectors.cveorg.collectors import CVEorgCollector, CVEorgCollectorException
from osidb.models import Flaw, Snippet, UpstreamData
from osidb.tests.factories import FlawFactory

pytestmark = pytest.mark.integration


class TestCVEorgRepositoryRecovery:
    @pytest.mark.parametrize("interrupted", [False, True])
    def test_recovery_discards_changes_and_updates(
        self, checkout, interrupted, update_repository, repo_git
    ):
        (checkout / "cve.json").write_text("local edit\n")
        repo_git(checkout, "add", "cve.json")
        (checkout / "new.json").write_text("local untracked\n")
        leftovers = checkout / "interrupted-checkout"
        leftovers.mkdir()
        (leftovers / "partial.json").write_text("partial\n")
        if interrupted:
            (checkout / ".git/osidb-update-in-progress").touch()
            (checkout / ".git/index.lock").touch()
        update_repository(checkout, previous_error=not interrupted)
        assert (checkout / "cve.json").read_text() == "updated\n"
        assert (checkout / "new.json").read_text() == "upstream\n"
        assert not leftovers.exists()
        assert not repo_git(checkout, "stash", "list")
        assert not repo_git(checkout, "status", "--porcelain")
        assert not (checkout / ".git/index.lock").exists()
        assert not (checkout / ".git/osidb-update-in-progress").exists()

    def test_failed_update_keeps_marker_and_git_diagnostics(
        self, checkout, update_repository, repo_git, caplog
    ):
        repo_git(
            checkout, "remote", "set-url", "origin", str(checkout / "missing-remote")
        )
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(
                CVEorgCollectorException, match=r"failed \(code 1\)"
            ) as exc:
                update_repository(checkout)
        assert (checkout / ".git/osidb-update-in-progress").exists()
        assert "missing-remote" not in str(exc.value)
        assert any(
            "does not appear" in record.getMessage() and record.levelno == logging.DEBUG
            for record in caplog.records
        )
        assert all(
            "missing-remote" not in record.getMessage()
            for record in caplog.records
            if record.levelno >= logging.INFO
        )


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

    @pytest.mark.parametrize("override", [False, True])
    def test_manual_command_blocklisted_cna(
        self, mock_keywords, mock_repo, monkeypatch, override
    ):
        cve_id = "CVE-2018-9208"
        # Avoid external synchronization while exercising real snippet/flaw creation.
        monkeypatch.setattr("apps.taskman.mixins.JIRA_TASKMAN_AUTO_SYNC_FLAW", False)
        monkeypatch.setattr("osidb.models.flaw.flaw.JIRA_TASKMAN_AUTO_SYNC_FLAW", False)
        monkeypatch.setattr("osidb.models.flaw.flaw.SYNC_FLAWS_TO_BZ", False)

        args = [cve_id] + (["--ignore-cna-blocklist"] if override else [])
        call_command("create_cveorg_flaw", *args)

        assert Flaw.objects.filter(cve_id=cve_id).exists() is override
        assert Snippet.objects.filter(external_id=cve_id).exists() is override

    @pytest.mark.vcr
    @pytest.mark.default_cassette(
        "TestCVEorgCollector.test_collect_cveorg_records.yaml"
    )
    def test_ignored_cve_with_blocked_cna_assignerid_for_collect(
        self, mock_keywords, mock_repo
    ):
        """
        Test that snippets and flaws are not created when the assigning cna is blocked by ps_constants
        """
        cc = CVEorgCollector()
        cc.get_repo_changes = Mock(
            return_value=(
                "CVE-2024-0181.json\nCVE-2018-9208.json\n",
                timezone.datetime(2024, 7, 1, tzinfo=timezone.get_current_timezone()),
            )
        )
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


class TestCVEorgCollectorException:
    repo_path = Path(__file__).resolve().parent

    def test_fail_clone_repo(self, monkeypatch):
        """
        Test that flaw and snippet are not created if the cvelistV5 repository was not created.
        """

        def clone_repo(self):
            raise CVEorgCollectorException

        monkeypatch.setattr(CVEorgCollector, "REPO_PATH", self.repo_path)
        monkeypatch.setattr(CVEorgCollector, "clone_repo", clone_repo)

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None

        with pytest.raises(CVEorgCollectorException):
            cc.collect()

        assert Snippet.objects.all().count() == 0
        assert Flaw.objects.all().count() == 0

    def test_fail_update_repo(self, monkeypatch):
        """
        Test that flaw and snippet are not created if the cvelistV5 repository was not updated.
        """

        def clone_repo(self):
            return

        def update_repo(self):
            raise CVEorgCollectorException

        monkeypatch.setattr(CVEorgCollector, "REPO_PATH", self.repo_path)
        monkeypatch.setattr(CVEorgCollector, "clone_repo", clone_repo)
        monkeypatch.setattr(CVEorgCollector, "update_repo", update_repo)

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None

        with pytest.raises(CVEorgCollectorException):
            cc.collect()

        assert Snippet.objects.all().count() == 0
        assert Flaw.objects.all().count() == 0

    def test_fail_get_repo_changes(self, monkeypatch):
        """
        Test that flaw and snippet are not created if the cvelistV5 repository changes were not fetched.
        """

        def clone_repo(self):
            return

        def update_repo(self):
            return

        def get_repo_changes(self):
            raise CVEorgCollectorException

        monkeypatch.setattr(CVEorgCollector, "REPO_PATH", self.repo_path)
        monkeypatch.setattr(CVEorgCollector, "clone_repo", clone_repo)
        monkeypatch.setattr(CVEorgCollector, "update_repo", update_repo)
        monkeypatch.setattr(CVEorgCollector, "get_repo_changes", get_repo_changes)

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None

        with pytest.raises(CVEorgCollectorException):
            cc.collect()

        assert Snippet.objects.all().count() == 0
        assert Flaw.objects.all().count() == 0

    def test_fail_get_cve_file_path(self, monkeypatch):
        """
        Test that flaw and snippet are not created if the cvelistV5 repository
        does not contain exactly one file path for a given cve.
        """

        def clone_repo(self):
            return

        def update_repo(self):
            return

        def get_cve_file_path(self, cve="CVE-2024-0181"):
            raise CVEorgCollectorException

        monkeypatch.setattr(CVEorgCollector, "REPO_PATH", self.repo_path)
        monkeypatch.setattr(CVEorgCollector, "clone_repo", clone_repo)
        monkeypatch.setattr(CVEorgCollector, "update_repo", update_repo)
        monkeypatch.setattr(CVEorgCollector, "get_cve_file_path", get_cve_file_path)

        cc = CVEorgCollector()
        cc.snippet_creation_enabled = True
        cc.snippet_creation_start_date = None

        with pytest.raises(CVEorgCollectorException):
            cc.collect_cve("CVE-2024-0181")

        assert Snippet.objects.all().count() == 0
        assert Flaw.objects.all().count() == 0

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
