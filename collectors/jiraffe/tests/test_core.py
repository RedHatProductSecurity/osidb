from datetime import datetime, timezone
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
from jira import Issue
from jira.exceptions import JIRAError

from collectors.jiraffe.constants import JIRA_DIRECT_LINK_TYPE
from collectors.jiraffe.core import JiraConnector, JiraQuerier
from collectors.jiraffe.exceptions import NonRecoverableJiraffeException

pytestmark = pytest.mark.unit


class TestJiraConnector:
    def test_jira_connection_gets_server_info(self):
        """get_server_info must be True for Cloud instance detection"""
        with patch("collectors.jiraffe.core.JIRA") as mock_jira:
            JiraConnector()._get_jira_connection()
            mock_jira.assert_called_once()
            assert mock_jira.call_args.kwargs["get_server_info"] is True


class TestJiraQuerier:
    """
    test that Jira queries work
    """

    @pytest.mark.vcr
    def test_get_issue(self):
        """
        test that getting the given Jira issue works
        """
        tracker = JiraQuerier().get_issue("ENTESB-8726")

        assert isinstance(tracker, Issue)
        assert tracker.key == "ENTESB-8726"

    @pytest.mark.vcr
    def test_get_issue_non_accessible(self):
        """
        test getting a non-accessible Jira issue
        """
        with pytest.raises(
            NonRecoverableJiraffeException,
            match="Issue access is restricted or it does not exist",
        ):
            JiraQuerier().get_issue("AA-863")

    @pytest.mark.vcr
    def test_get_issue_non_existing(self):
        """
        test getting a non-exisiting Jira issue
        """
        with pytest.raises(
            NonRecoverableJiraffeException,
            match="Issue access is restricted or it does not exist",
        ):
            JiraQuerier().get_issue("TESTING-NONSENSE")

    @pytest.mark.vcr
    def test_get_tracker_period(self):
        """
        test that getting the Jira issues in the give period works
        """
        from_dt = datetime(2014, 6, 16, 0, 0, 0, tzinfo=timezone.utc)
        till_dt = datetime(2014, 9, 19, 0, 0, 0, tzinfo=timezone.utc)
        trackers = JiraQuerier().get_tracker_period(from_dt, till_dt)

        assert len(trackers) == 5
        assert all(isinstance(tracker, Issue) for tracker in trackers)
        assert sorted(tracker.key for tracker in trackers) == [
            "ENTESB-1766",
            "ENTESB-1767",
            "ENTMQ-701",
            "ENTMQ-754",
            "ENTMQ-755",
        ]

    @pytest.mark.vcr
    def test_query_tracker_both_issue_types(self):
        """
        test that tracker quering counts for both Bug and Vulnerability
        issue type
        """
        from_dt = datetime(2024, 9, 30, 14, 0, 0, tzinfo=timezone.utc)
        before_dt = datetime(2024, 10, 1, 0, 0, 0, tzinfo=timezone.utc)

        jq = JiraQuerier()
        query_list = []
        query_list = jq.query_trackers(query_list)
        query_list = jq.query_updated(query_list, from_dt, before_dt)

        trackers = jq.run_query(query_list, fields="issuekey,issuetype")

        assert len(trackers) == 3
        assert all(isinstance(tracker, Issue) for tracker in trackers)
        assert any(tracker.fields.issuetype.name == "Bug" for tracker in trackers)
        assert any(
            tracker.fields.issuetype.name == "Vulnerability" for tracker in trackers
        )


class TestJiraQuerierCreateIssueLink:
    """
    test the OSIM task to tracker issue link creation
    """

    def test_create_issue_link(self):
        """
        test that the link is created with the OSIM task as the inward issue
        so that the tracker displays the inward phrase "is triggered by"
        """
        with patch.object(
            JiraQuerier, "jira_conn", new_callable=PropertyMock
        ) as mock_conn:
            mock_conn.return_value.create_issue_link.return_value = MagicMock(
                status_code=201
            )
            response = JiraQuerier().create_issue_link(
                inward_issue="OSIM-62926",
                outward_issue="OSIDB-1",
            )

        mock_conn.return_value.create_issue_link.assert_called_once_with(
            type=JIRA_DIRECT_LINK_TYPE,
            inwardIssue="OSIM-62926",
            outwardIssue="OSIDB-1",
        )
        assert response.status_code == 201

    def test_create_issue_link_error(self, caplog):
        """
        test that a Jira error is logged and reported back instead of raised
        """
        jira_response = MagicMock()
        jira_response.json.return_value = {"errorMessages": ["No link type Triggers"]}
        error = JIRAError(status_code=404, response=jira_response)

        with patch.object(
            JiraQuerier, "jira_conn", new_callable=PropertyMock
        ) as mock_conn:
            mock_conn.return_value.create_issue_link.side_effect = error
            with caplog.at_level("ERROR"):
                response = JiraQuerier().create_issue_link(
                    inward_issue="OSIM-62926",
                    outward_issue="OSIDB-1",
                )

        assert response.status_code == 404
        assert response.data == {"errorMessages": ["No link type Triggers"]}
        assert "Jira error when creating issue link" in caplog.text
