"""
Jira tracker query module
"""

import json
import logging

from jira import JIRAError

from apps.trackers.exceptions import BTSException
from collectors.jiraffe.constants import JIRA_ARCHIVED_PROJECT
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
        """Allow local persistence only after positively confirming an archive.

        Resolve the issue's current project rather than its key prefix or product
        definitions, which can be stale after moves. Successful updates need no
        additional requests. Authentication, authorization, and transport errors
        are never treated as archive evidence.
        """
        try:
            self._update_remote(tracker)
        except (BTSException, JIRAError) as exc:
            if isinstance(exc, JIRAError) and exc.status_code != 400:
                raise

            # Query building can fail before the PUT if an archived project's
            # field metadata is no longer available. Verify that case too.
            issue = self.jira_conn.issue(tracker.external_system_id, fields="project")
            project_id = issue.raw.get("fields", {}).get("project", {}).get("id")
            if not project_id:
                raise
            project = self.jira_conn.project(project_id).raw
            if project.get("archived") is not True or project.get("id") != project_id:
                raise

            tracker.meta_attr[JIRA_ARCHIVED_PROJECT] = project_id
            logger.warning(
                "Skipping Jira update for tracker %s: project %s is archived; saving locally only",
                tracker.external_system_id,
                project_id,
            )
            return tracker

        tracker.meta_attr.pop(JIRA_ARCHIVED_PROJECT, None)
        return tracker

    def _update_remote(self, tracker):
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
