import json
from contextlib import nullcontext
from io import StringIO
from unittest.mock import Mock

import pytest
from django.core.management import call_command

from collectors.cveorg.collectors import CVEorgCollector

pytestmark = pytest.mark.unit


@pytest.fixture
def enable_db_access_for_all_tests():
    """These isolated command tests do not use the database."""


@pytest.fixture
def bypass_rls():
    """The collector's ACL operation is mocked for these tests."""


@pytest.fixture
def manual_collector(monkeypatch, tmp_path):
    """Use the real command and collector validation without a database or network."""
    cve_id = "CVE-2018-9208"
    content = {
        "cveMetadata": {
            "cveId": cve_id,
            "assignerOrgId": "blocked-cna",
            "state": "PUBLISHED",
        },
    }
    path = tmp_path / f"{cve_id}.json"
    path.write_text(json.dumps(content))

    collector = object.__new__(CVEorgCollector)
    collector.clone_repo = Mock()
    collector.update_repo = Mock()
    collector.get_cve_file_path = Mock(return_value=str(path))
    collector.extract_content = Mock(return_value={"cve_id": cve_id, "cvss_scores": []})
    collector.save_snippet_and_flaw = Mock(return_value=(True, True))
    collector.upsert_cvss_scores = Mock()
    affected_upsert = Mock()

    monkeypatch.setattr(
        "osidb.management.commands.create_cveorg_flaw.CVEorgCollector",
        lambda: collector,
    )
    monkeypatch.setattr("collectors.cveorg.collectors.set_user_acls", Mock())
    monkeypatch.setattr(
        "collectors.cveorg.collectors.get_keywords", Mock(return_value=["blocked-cna"])
    )
    monkeypatch.setattr("collectors.cveorg.collectors.transaction.atomic", nullcontext)
    monkeypatch.setattr(
        "collectors.cveorg.collectors.upsert_affected_from_record", affected_upsert
    )
    return collector, path, content, affected_upsert


@pytest.mark.parametrize("option", [None, "--ignore-cna-blocklist"])
def test_manual_command_blocklisted_cna(manual_collector, option):
    collector, _, _, affected_upsert = manual_collector
    output = StringIO()
    args = ["CVE-2018-9208"] + ([option] if option else [])

    call_command("create_cveorg_flaw", *args, stdout=output)

    if option:
        assert "created successfully" in output.getvalue()
        collector.save_snippet_and_flaw.assert_called_once()
        affected_upsert.assert_called_once()
    else:
        assert "blocked CNA" in output.getvalue()
        collector.save_snippet_and_flaw.assert_not_called()
        affected_upsert.assert_not_called()

    # The override must not persist on the collector or affect later processing.
    collector.save_snippet_and_flaw.reset_mock()
    assert "blocked CNA" in collector.collect_cve("CVE-2018-9208")
    collector.save_snippet_and_flaw.assert_not_called()


@pytest.mark.parametrize("restriction", ["rejected", "windows"])
def test_override_keeps_other_validation(manual_collector, monkeypatch, restriction):
    collector, path, content, affected_upsert = manual_collector
    if restriction == "rejected":
        content["cveMetadata"]["state"] = "REJECTED"
        path.write_text(json.dumps(content))
    else:
        monkeypatch.setattr(
            "collectors.cveorg.collectors._is_windows_only_cve", lambda _: True
        )

    output = StringIO()
    call_command(
        "create_cveorg_flaw", "CVE-2018-9208", "--ignore-cna-blocklist", stdout=output
    )

    assert ("rejected" if restriction == "rejected" else "Windows") in output.getvalue()
    collector.save_snippet_and_flaw.assert_not_called()
    affected_upsert.assert_not_called()


def test_unblocked_cna_is_processed_by_default(manual_collector):
    collector, path, content, affected_upsert = manual_collector
    content["cveMetadata"]["assignerOrgId"] = "allowed-cna"
    path.write_text(json.dumps(content))
    output = StringIO()

    call_command("create_cveorg_flaw", "CVE-2018-9208", stdout=output)

    assert "created successfully" in output.getvalue()
    collector.save_snippet_and_flaw.assert_called_once()
    affected_upsert.assert_called_once()


def test_override_applies_to_each_cve_and_invalid_id_is_rejected(manual_collector):
    collector, path, content, affected_upsert = manual_collector
    second_path = path.with_name("CVE-2018-9209.json")
    content["cveMetadata"]["cveId"] = "CVE-2018-9209"
    second_path.write_text(json.dumps(content))
    collector.get_cve_file_path.side_effect = [str(path), str(second_path)]
    output, errors = StringIO(), StringIO()

    call_command(
        "create_cveorg_flaw",
        "--ignore-cna-blocklist",
        "CVE-2018-9208",
        "invalid",
        "CVE-2018-9209",
        stdout=output,
        stderr=errors,
    )

    assert output.getvalue().count("created successfully") == 2
    assert "not a valid CVE" in errors.getvalue()
    assert collector.save_snippet_and_flaw.call_count == 2
    assert affected_upsert.call_count == 2
