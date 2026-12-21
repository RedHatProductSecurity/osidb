"""
Test that OSIDB can fallback in case a Jira project is archived
"""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from django.db import transaction
from jira import JIRAError
from requests.exceptions import ConnectionError, Timeout

from apps.trackers.exceptions import MissingJiraProjectMetadata
from apps.trackers.jira.save import TrackerJiraSaver
from collectors.jiraffe.constants import JIRA_ARCHIVED_PROJECT
from collectors.jiraffe.convertors import JiraTrackerConvertor
from osidb.models import Affect, Flaw, Tracker
from osidb.serializer import FlawSerializer
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def jira_saver(monkeypatch):
    tracker = SimpleNamespace(
        external_system_id="ARCHIVE-123", is_closed=False, meta_attr={}
    )
    saver = TrackerJiraSaver(tracker, "test-token", "analyst@example.com")
    saver._jira_conn = Mock()
    saver._jira_conn_timestamp = datetime.now()
    saver._jira_conn._get_url.return_value = "https://example.com/rest/api/2/issue"
    builder = Mock()
    builder.return_value.query = {
        "key": tracker.external_system_id,
        "fields": {"project": {"key": "ARCHIVE"}, "security": None},
    }
    monkeypatch.setattr(saver, "get_builder", lambda: builder)
    saver.jira_conn.issue.return_value = SimpleNamespace(
        raw={"fields": {"project": {"id": "10000", "key": "MOVED"}}}
    )
    saver.jira_conn.project.return_value = SimpleNamespace(
        raw={"id": "10000", "archived": True}
    )
    saver.jira_conn._session.put.side_effect = JIRAError(
        status_code=400, text="Project archived or permission denied"
    )
    return saver


@pytest.mark.parametrize("missing_metadata", [False, True])
def test_confirmed_archived_project_allows_local_update(
    jira_saver, monkeypatch, missing_metadata, caplog
):
    """Confirm the current project, even when the builder cannot make a query."""
    if missing_metadata:
        monkeypatch.setattr(
            jira_saver, "get_builder", Mock(side_effect=MissingJiraProjectMetadata())
        )

    assert jira_saver.save() is jira_saver.tracker
    jira_saver.jira_conn.issue.assert_called_once_with("ARCHIVE-123", fields="project")
    jira_saver.jira_conn.project.assert_called_once_with("10000")
    assert jira_saver.tracker.meta_attr[JIRA_ARCHIVED_PROJECT] == "10000"
    assert "saving locally only" in caplog.text
    if missing_metadata:
        jira_saver.jira_conn._session.put.assert_not_called()
    else:
        jira_saver.jira_conn._session.put.assert_called_once()


@pytest.mark.enable_signals
@pytest.mark.parametrize(
    "issuetype,closed",
    [("Bug", False), ("Bug", True), ("Vulnerability", False), ("Vulnerability", True)],
)
@pytest.mark.parametrize("stale_download", [False, True])
def test_archived_project_unembargo_persists_locally(
    jira_saver, monkeypatch, enable_jira_tracker_sync, issuetype, closed, stale_download
):
    """Exercise local ACL propagation and the serializer's real tracker sync."""
    stream = PsUpdateStreamFactory(
        ps_module=PsModuleFactory(bts_name="jboss", bts_key="ARCHIVE")
    )
    flaw = FlawFactory(embargoed=True)
    affect = AffectFactory(
        flaw=flaw,
        ps_module=stream.ps_module.name,
        ps_update_stream=stream.name,
        affectedness=Affect.AffectAffectedness.AFFECTED,
        resolution=Affect.AffectResolution.DELEGATED,
    )
    tracker = TrackerFactory(
        affects=[affect],
        embargoed=True,
        type=Tracker.TrackerType.JIRA,
        ps_update_stream=stream.name,
        external_system_id="ARCHIVE-123",
        updated_dt=datetime(2019, 1, 1, tzinfo=timezone.utc),
        meta_attr={"jira_issuetype": issuetype},
        status="Closed" if closed else "Open",
        resolution="Done" if closed else "",
    )
    if stale_download:
        issue = SimpleNamespace(
            key=tracker.external_system_id,
            fields=SimpleNamespace(
                summary=f"{flaw.cve_id} {affect.ps_component} [{stream.name}]",
                customfield_10832=stream.name,
                labels=[f"pscomponent:{affect.ps_component}"],
                created="2018-01-01T00:00:00.000+0000",
                updated="2020-01-01T00:00:00.000+0000",
                resolutiondate=None,
                status=SimpleNamespace(name="Closed"),
                resolution=SimpleNamespace(name="Done"),
                security=SimpleNamespace(name="Embargoed Security Issue"),
                issuetype=SimpleNamespace(name=issuetype),
            ),
        )
        # Conversion reads embargoed ACLs before the local unembargo commits.
        download = JiraTrackerConvertor(issue).tracker
        assert download is not None
        assert download.tracker.is_embargoed
        assert JIRA_ARCHIVED_PROJECT not in download.tracker.meta_attr
    remote = jira_saver.jira_conn
    monkeypatch.setattr(TrackerJiraSaver, "_get_jira_connection", lambda self: remote)
    serializer = FlawSerializer()
    monkeypatch.setattr(serializer, "get_bz_api_key", lambda: None)
    monkeypatch.setattr(serializer, "get_jira_token", lambda: "test-token")
    monkeypatch.setattr(serializer, "get_jira_email", lambda: "analyst@example.com")
    old_flaw = Flaw.objects.get(pk=flaw.pk)

    with transaction.atomic():
        flaw.unembargo_dt = datetime(2000, 1, 1, tzinfo=timezone.utc)
        flaw.unembargo()
        serializer.update_trackers(old_flaw, flaw)

    for instance in (flaw, affect, tracker):
        instance.refresh_from_db()
        assert instance.is_public
    assert tracker.meta_attr[JIRA_ARCHIVED_PROJECT] == "10000"
    remote.project.assert_called_once_with("10000")
    assert remote._session.put.call_count <= 1  # No retries after archive confirmation.

    if stale_download:
        # Persist the already prepared download after the successful unembargo.
        download.save()
        tracker.refresh_from_db()
        assert tracker.is_public
        assert tracker.meta_attr[JIRA_ARCHIVED_PROJECT] == "10000"
        assert tracker.status == "Closed"  # Other remote fields still import.


@pytest.mark.parametrize(
    "error",
    [JIRAError(status_code=status) for status in (401, 403, 404, 429, 500, 503)]
    + [ConnectionError("Jira unavailable"), Timeout("Jira timed out")],
)
@pytest.mark.parametrize("operation", ["update", "issue", "project"])
def test_remote_failure_is_not_bypassed(jira_saver, error, operation):
    """No auth, permission, server or network error establishes an archive."""
    remote = jira_saver.jira_conn
    method = (
        remote._session.put if operation == "update" else getattr(remote, operation)
    )
    method.side_effect = error
    with pytest.raises(type(error)) as exc:
        jira_saver.save()
    assert exc.value is error
    assert JIRA_ARCHIVED_PROJECT not in jira_saver.tracker.meta_attr
    if operation == "update":
        remote.issue.assert_not_called()


@pytest.mark.parametrize(
    "project",
    [
        {"id": "10000", "archived": False},
        {"id": "10000"},
        {"id": "10000", "archived": "true"},
        {"id": "10000", "archived": 1},
        {"id": "different-project", "archived": True},
    ],
)
def test_unconfirmed_archive_preserves_original_error(jira_saver, project):
    error = jira_saver.jira_conn._session.put.side_effect
    jira_saver.jira_conn.project.return_value.raw = project
    with pytest.raises(JIRAError) as exc:
        jira_saver.save()
    assert exc.value is error
    assert JIRA_ARCHIVED_PROJECT not in jira_saver.tracker.meta_attr


def test_successful_update_clears_local_only_marker(jira_saver):
    """Restored projects can synchronize again without a cached archive bypass."""
    jira_saver.tracker.meta_attr = {JIRA_ARCHIVED_PROJECT: "10000", "other": "keep"}
    jira_saver.jira_conn._session.put.side_effect = None
    assert jira_saver.save() is jira_saver.tracker
    assert jira_saver.tracker.meta_attr == {"other": "keep"}
    jira_saver.jira_conn._session.put.assert_called_once()
    jira_saver.jira_conn.project.assert_not_called()
