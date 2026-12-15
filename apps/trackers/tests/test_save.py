"""
tracker saver tests
"""

import uuid
from unittest.mock import MagicMock, PropertyMock, call, patch

import pytest
from jira import JIRAError

from apps.bbsync.save import BugzillaSaver
from apps.trackers.bugzilla.save import TrackerBugzillaSaver
from apps.trackers.exceptions import BTSException, UnsupportedTrackerError
from apps.trackers.jira.query import OldTrackerJiraQueryBuilder, TrackerJiraQueryBuilder
from apps.trackers.jira.save import TrackerJiraSaver
from apps.trackers.save import TrackerSaver
from collectors.bzimport.collectors import (
    BugzillaTrackerCollector,
    BZTrackerDownloadManager,
)
from collectors.jiraffe.collectors import (
    JiraTrackerCollector,
    JiraTrackerDownloadManager,
)
from osidb.models import Affect, Tracker
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

pytestmark = pytest.mark.unit


class TestTrackerSaver:
    def test_refuse_multi_cve_flaw(self):
        """
        test that a multi-CVE flaw is refused with the expected
        error message when attemting to file a tracker against it
        """
        ps_module = PsModuleFactory(bts_name="bugzilla")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        flaw1 = FlawFactory(bz_id="12345", cve_id="CVE-2020-1111")
        flaw2 = FlawFactory(
            bz_id="12345", cve_id="CVE-2020-2222", embargoed=flaw1.embargoed
        )

        affect1 = AffectFactory(
            flaw=flaw1,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )
        affect2 = AffectFactory(
            flaw=flaw2,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component=affect1.ps_component,
        )

        tracker = TrackerFactory(
            affects=[affect1, affect2],
            embargoed=flaw1.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        with pytest.raises(
            UnsupportedTrackerError,
            match="Creating trackers for flaws with multiple CVEs is not supported",
        ):
            TrackerSaver(tracker, bz_api_key="SECRET")

    def test_bugzilla(self):
        """
        test that the general TrackerSaver turns into TrackerBugzillaSaver for Bugzilla trackers
        """
        ps_module = PsModuleFactory(bts_name="bugzilla")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        assert isinstance(
            TrackerSaver(tracker, bz_api_key="SECRET"), TrackerBugzillaSaver
        )

    def test_bugzilla_no_secret(self):
        """
        test that the tracker filing is refused with the expected error message
        when attemting to file a Bugzilla tracker without providing the API key
        """
        ps_module = PsModuleFactory(bts_name="bugzilla")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        with pytest.raises(
            AssertionError,
            match="Bugzilla API key not provided",
        ):
            TrackerSaver(tracker)

    def test_jira(self, jira_token, jira_email):
        """
        test that the general TrackerSaver turns into TrackerJiraSaver for Jira trackers
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        assert isinstance(
            TrackerSaver(tracker, jira_token=jira_token, jira_email=jira_email),
            TrackerJiraSaver,  # nosec
        )

    def test_jira_no_secret(self):
        """
        test that the tracker filing is refused with the expected error message
        when attemting to file a Jira tracker without providing the access token
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        with pytest.raises(
            AssertionError,
            match="Jira access token not provided",
        ):
            TrackerSaver(tracker)

    def test_empty_bz_id(self, jira_token, jira_email):
        """
        test we can fill a tracker without bz_id
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        # need two empty bz_id flaws to test conflict
        FlawFactory(bz_id=None)
        flaw = FlawFactory(bz_id=None)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
            flaw=flaw,
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        TrackerSaver(tracker, jira_token=jira_token, jira_email=jira_email)  # nosec


class TestTrackerModelSave:
    """
    test the tracker model save funtionality
    which integrates with the TrackerSaver class
    """

    def test_bugzilla_db_only(self, monkeypatch):
        """
        test the default Bugzilla tracker database only save
        """
        import osidb.models.tracker as tracker

        monkeypatch.setattr(tracker, "SYNC_TRACKERS_TO_BZ", False)

        ps_module = PsModuleFactory(bts_name="bugzilla")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        with (
            patch.object(
                BugzillaSaver, "save", return_value=tracker
            ) as bugzilla_save_mock,
            patch.object(
                BugzillaTrackerCollector, "sync_tracker"
            ) as bugzilla_load_mock,
        ):
            tracker.save(bz_api_key="SECRET")

            assert not bugzilla_save_mock.called
            assert not bugzilla_load_mock.called

    def test_bugzilla_backend(self, enable_bz_sync):
        """
        test the Bugzilla tracker backend save
        """
        ps_module = PsModuleFactory(
            bts_name="bugzilla", ps_product__business_unit="Community"
        )
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            flaw__embargoed=False,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        with (
            patch.object(
                TrackerBugzillaSaver, "save", return_value=tracker
            ) as bugzilla_save_mock,
            patch.object(
                BugzillaTrackerCollector, "sync_tracker"
            ) as bugzilla_load_mock,
            patch.object(
                BZTrackerDownloadManager, "link_tracker_with_affects"
            ) as bugzilla_tracker_link_mock,
        ):
            tracker.save(bz_api_key="SECRET")

            assert bugzilla_save_mock.called
            # the rest is done async
            assert not bugzilla_load_mock.called
            assert not bugzilla_tracker_link_mock.called

    def test_jira_db_only(self):
        """
        test the default Jira tracker database only save
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        with (
            patch.object(
                TrackerJiraSaver, "save", return_value=tracker
            ) as jira_save_mock,
            patch.object(JiraTrackerCollector, "collect") as jira_load_mock,
        ):
            tracker.save(jira_token="SECRET")  # nosec

            assert not jira_save_mock.called
            assert not jira_load_mock.called

    def test_jira_backend(self, enable_jira_tracker_sync, jira_token, jira_email):
        """
        test the Jira tracker backend save
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        with (
            patch.object(
                TrackerJiraSaver, "save", return_value=tracker
            ) as jira_save_mock,
            patch.object(JiraTrackerCollector, "collect") as jira_load_mock,
            patch.object(
                JiraTrackerDownloadManager, "link_tracker_with_affects"
            ) as jira_tracker_link_mock,
        ):
            tracker.save(jira_token=jira_token, jira_email=jira_email)  # nosec

            assert jira_save_mock.called
            # the rest is done async
            assert not jira_load_mock.called
            assert not jira_tracker_link_mock.called


class TestTrackerJiraSaverIssuetype:
    """
    Test handling of jira issuetype in TrackerJiraSaver
    """

    @pytest.mark.parametrize(
        "issuetype_param,expected_builder",
        [
            (None, OldTrackerJiraQueryBuilder),
            ("Bug", OldTrackerJiraQueryBuilder),
            ("Vulnerability", TrackerJiraQueryBuilder),
            ("Invalid", None),
        ],
    )
    def test_jira_issuetype(
        self, issuetype_param, expected_builder, jira_email, jira_token
    ):
        """
        test that the general TrackerSaver turns into TrackerJiraSaver for Jira trackers
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        i = TrackerSaver(
            tracker,
            jira_token=jira_token,
            jira_email=jira_email,
            jira_issuetype=issuetype_param,
        )  # nosec
        assert isinstance(i, TrackerJiraSaver)
        assert i._jira_issuetype == issuetype_param
        if expected_builder is not None:
            assert i.get_builder() is expected_builder
        else:
            with pytest.raises(BTSException):
                i.get_builder()

    @pytest.mark.parametrize(
        "issuetype_param",
        [None, "Bug", "Vulnerability", "Invalid"],
    )
    def test_jira_error_logging(self, caplog, issuetype_param, jira_token, jira_email):
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_module=ps_module,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )

        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
            uuid=str(uuid.uuid4()),
        )
        saver = TrackerSaver(
            tracker,
            jira_token=jira_token,
            jira_issuetype=issuetype_param,
            jira_email=jira_email,
        )
        mock_builder = type(
            "MockQueryBuilder",
            (),
            {"query": {"fields": {}}, "query_comment": None},
        )()
        with (
            patch.object(
                saver,
                "get_builder",
                return_value=lambda tracker: mock_builder,
            ) as mock_get_builder,
            patch.object(
                saver.jira_conn,
                "create_issue",
                side_effect=JIRAError(
                    status_code=422, text="JIRAError during tracker creation"
                ),
            ) as mock_create_issue,
        ):
            with caplog.at_level("ERROR"):
                with pytest.raises(JIRAError):
                    saver.create(tracker)

        assert mock_get_builder.called
        assert mock_create_issue.called
        assert "JIRAError during tracker creation" in caplog.text
        assert str(tracker.uuid) in caplog.text


class TestTrackerJiraSaverCreate:
    """
    Test OSIM flaw remote links on Jira tracker creation
    """

    @pytest.mark.parametrize(
        "links",
        [
            [],
            [("https://osim.example.com/flaws/CVE-2024-1", "OSIM flaw CVE-2024-1")],
        ],
    )
    def test_create_adds_osim_links(self, links):
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )
        builder = MagicMock()
        builder.query = {"fields": {}}
        builder.query_comment = None
        builder.osim_flaw_links = links
        saver = TrackerJiraSaver(tracker, "token", "email", "Vulnerability")
        with (
            patch.object(
                TrackerJiraSaver, "get_builder", return_value=lambda t: builder
            ),
            patch.object(
                TrackerJiraSaver, "jira_conn", new_callable=PropertyMock
            ) as conn,
            patch.object(TrackerJiraSaver, "add_link") as add_link,
        ):
            conn.return_value.create_issue.return_value = MagicMock(key="OSIDB-1")
            saver.create(tracker)
        assert add_link.call_args_list == [
            call(issue_key="OSIDB-1", url=url, title=title) for url, title in links
        ]

    @pytest.mark.parametrize(
        "task_keys",
        [
            [],
            ["OSIM-62926"],
            ["OSIM-62926", "OSIM-62927"],
        ],
    )
    def test_create_adds_osim_task_issue_links(self, task_keys):
        """
        test that one issue link to the OSIM task is created per task key
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )
        builder = MagicMock()
        builder.query = {"fields": {}}
        builder.query_comment = None
        builder.osim_flaw_links = []
        builder.osim_task_keys = task_keys
        saver = TrackerJiraSaver(tracker, "token", "email", "Vulnerability")
        with (
            patch.object(
                TrackerJiraSaver, "get_builder", return_value=lambda t: builder
            ),
            patch.object(
                TrackerJiraSaver, "jira_conn", new_callable=PropertyMock
            ) as conn,
            patch.object(TrackerJiraSaver, "add_link"),
            patch.object(TrackerJiraSaver, "create_issue_link") as create_issue_link,
        ):
            conn.return_value.create_issue.return_value = MagicMock(key="OSIDB-1")
            saver.create(tracker)
        assert create_issue_link.call_args_list == [
            call(inward_issue=task_key, outward_issue="OSIDB-1")
            for task_key in task_keys
        ]

    def test_update_adds_no_issue_links(self):
        """
        test that updating an existing tracker creates no issue links
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
            external_system_id="OSIDB-1",
        )
        builder = MagicMock()
        builder.query = {"key": "OSIDB-1", "fields": {}}
        builder.osim_task_keys = ["OSIM-62926"]
        saver = TrackerJiraSaver(tracker, "token", "email", "Vulnerability")
        with (
            patch.object(
                TrackerJiraSaver, "get_builder", return_value=lambda t: builder
            ),
            patch.object(TrackerJiraSaver, "jira_conn", new_callable=PropertyMock),
            patch.object(TrackerJiraSaver, "create_issue_link") as create_issue_link,
        ):
            saver.save()
        create_issue_link.assert_not_called()
