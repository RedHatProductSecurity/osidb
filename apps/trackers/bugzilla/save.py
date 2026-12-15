"""
Bugzilla tracker funtionality module
"""

from apps.bbsync.save import BugzillaSaver
from apps.trackers.exceptions import UnsupportedTrackerError
from osidb.models import Tracker

from .query import TrackerBugzillaQueryBuilder


class TrackerBugzillaSaver(BugzillaSaver):
    """
    Bugzilla tracker bug save handler

    Bugzilla trackers are filed once and never updated afterwards (communities
    requested not to be notified about subsequent changes), so this handler
    only ever creates a tracker and refuses to update an existing one.
    """

    @property
    def tracker(self):
        """
        concrete name shortcut
        """
        return self.instance

    @property
    def model(self):
        """
        Tracker model class getter
        """
        return Tracker

    @property
    def query_builder(self):
        """
        query builder class getter
        """
        return TrackerBugzillaQueryBuilder

    def save(self):
        """
        create the tracker in Bugzilla

        Bugzilla trackers are create-only; updating an existing one is not
        supported and is rejected rather than silently diverging from Bugzilla
        """
        if self.instance.bz_id:
            raise UnsupportedTrackerError(
                f"Bugzilla tracker {self.instance.bz_id} already exists and "
                "Bugzilla trackers are never updated"
            )
        return self.create()
