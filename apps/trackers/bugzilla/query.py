import json
import logging

from apps.bbsync.query import BugzillaQueryBuilder
from apps.trackers.common import TrackerQueryBuilder
from apps.trackers.exceptions import TrackerCreationError
from osidb.cc import BugzillaAffectCCBuilder

logger = logging.getLogger(__name__)


class TrackerBugzillaQueryBuilder(BugzillaQueryBuilder, TrackerQueryBuilder):
    """
    Bugzilla tracker bug query builder to generate the tracker save query

    Bugzilla trackers are filed for community products only, are never embargoed
    and are never updated, so the query is always a minimal creation one. See
    the tracker construction requirements for the authoritative specification.
    """

    def generate(self):
        """
        generate query
        """
        self.check_fileable()

        self.generate_base()
        self.generate_blocks()
        self.generate_component()
        self.generate_description()
        self.generate_keywords()
        self.generate_summary()
        self.generate_whiteboard()

    def check_fileable(self):
        """
        safety check that the tracker may be filed in Bugzilla

        Bugzilla trackers are supported for community products only and must
        never be filed while embargoed - enforce both invariants explicitly
        """
        if not self.ps_module.ps_product.is_community:
            raise TrackerCreationError(
                f"Bugzilla trackers are filed for community products only "
                f"(PS module {self.ps_module.name} is not community)"
            )

        if self.tracker.is_embargoed or any(flaw.is_embargoed for flaw in self.flaws):
            raise TrackerCreationError(
                "Bugzilla trackers must not be filed while embargoed"
            )

    def generate_base(self):
        """
        generate static base of the query
        """
        self._query = {
            "product": self.ps_module.bts_key,
            "version": self.ps_update_stream.version,
        }
        # priority and severity is mirrored
        self._query["priority"] = self._query["severity"] = (
            self.IMPACT_TO_SEVERITY_PRIORITY[self.tracker.aggregated_impact]
        )

    def generate_blocks(self):
        """
        generate query for the blocks array

        the relation between a flaw and a tracker is always in the way
        that the tracker blocks the flaw so the flaw depends_on the tracker
        """
        # there may be multiple flaws in OSIDB with the same Bugzilla ID
        flaw_ids = sorted({flaw.bz_id for flaw in self.flaws if flaw.bz_id is not None})
        if flaw_ids:
            self._query["blocks"] = flaw_ids

    def generate_component(self):
        """
        generate Bugzilla component

        the resolution follows the component overrides, the component
        split-off and the identity (see BugzillaAffectCCBuilder.ps2bz_component)
        """
        self._query["component"] = BugzillaAffectCCBuilder(
            self.tracker.affects.first(),
            embargoed=False,  # community trackers are never embargoed
        ).ps2bz_component()

    def generate_description(self):
        """
        generate query for tracker description
        """
        self._query["description"] = self.description
        # auto-created description should be always public
        self._query["comment_is_private"] = False

    def generate_keywords(self):
        """
        generate keywords query
        """
        self._query["keywords"] = ["Security", "SecurityTracking"]

    def generate_summary(self):
        """
        generate query for tracker summary
        """
        self._query["summary"] = self.summary

    def generate_whiteboard(self):
        """
        generate query for the tracker whiteboard
        """
        self._query["whiteboard"] = json.dumps(
            {"flaws": [str(flaw.uuid) for flaw in self.flaws]}
        )
