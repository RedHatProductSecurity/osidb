"""
Jira tracker query module
"""

import json
import logging

from jira import JIRAError

from apps.trackers.exceptions import BTSException
from collectors.jiraffe.core import JiraQuerier

from .constants import JIRA_SERVER
from .query import OldTrackerJiraQueryBuilder, TrackerJiraQueryBuilder

logger = logging.getLogger(__name__)


class TrackerJiraSaver(JiraQuerier):
    """
    Jira tracker bug save handler
    """

    def __init__(self, tracker, token, email, jira_issuetype=None) -> None:
        """
        Instantiate a new JiraTrackerQuerier object.

        Keyword arguments:
        token -- user token used in every request to Jira
        email -- user email used in every request to Jira
        """
        super().__init__()
        self.tracker = tracker
        self._jira_server = JIRA_SERVER
        self._jira_token = token
        self._jira_email = email
        self._jira_issuetype = jira_issuetype

    def save(self):
        """
        generic save serving as class entry point
        which calls create or update handler to continue
        returns an updated instance (without saving)
        """
        return (
            self.create(self.tracker)
            if not self.tracker.external_system_id
            else self.update(self.tracker)
        )

    def get_builder(self):
        if not self._jira_issuetype:
            return OldTrackerJiraQueryBuilder

        if self._jira_issuetype == "Bug":
            return OldTrackerJiraQueryBuilder
        elif self._jira_issuetype == "Vulnerability":
            return TrackerJiraQueryBuilder
        else:
            raise BTSException(
                f"Unexpected Jira issuetype {self._jira_issuetype} in TrackerJiraSaver"
            )

    def create(self, tracker):
        """
        create a representation of tracker model in Jira
        """
        builder = self.get_builder()
        querybuilder = builder(tracker)
        query = querybuilder.query
        comment = querybuilder.query_comment
        try:
            issue = self.jira_conn.create_issue(fields=query["fields"], prefetch=True)
        except JIRAError as e:
            logger.error(
                "JIRAError during tracker creation: %s | ps_update_stream=%s | ps_module=%s | ps_component=%s | uuid=%s",
                str(e),
                getattr(tracker, "ps_update_stream", None),
                getattr(tracker, "ps_module", None),
                getattr(tracker, "ps_component", None),
                getattr(tracker, "uuid", None),
            )
            raise
        tracker.external_system_id = issue.key
        if comment:
            self.create_comment(
                issue_key=issue.key,
                body=comment,
            )
        for reference in tracker.references:
            self.add_link(
                issue_key=issue.key,
                url=reference.url,
                title=reference.description,
            )

        for url, title in querybuilder.osim_flaw_links:
            self.add_link(issue_key=issue.key, url=url, title=title)

        for task_key in querybuilder.osim_task_keys:
            self.create_issue_link(
                inward_issue=task_key,
                outward_issue=issue.key,
            )
        return tracker

    def update(self, tracker):
        """
        update an existing representation of tracker model in Jira
        """
        builder = self.get_builder()(tracker)

        if tracker.is_closed:
            if isinstance(builder, TrackerJiraQueryBuilder):
                builder.generate_only_embargo_and_security_level()
            else:
                builder.generate_only_security()

        query = builder.query

        url = f"{self.jira_conn._get_url('issue')}/{query['key']}"
        self.jira_conn._session.put(url, json.dumps(query))
        return tracker
