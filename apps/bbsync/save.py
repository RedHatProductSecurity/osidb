import requests

from collectors.bzimport.collectors import BugzillaQuerier
from osidb.exceptions import DataInconsistencyException
from osidb.models import Flaw

from .exceptions import UnsaveableFlawError
from .query import FlawBugzillaQueryBuilder


class BugzillaSaver(BugzillaQuerier):
    """
    Bugzilla bug save handler underlying model instance
    the instance validity is assumed and not checked
    """

    @property
    def model(self):
        """
        instance model class getter
        needs to be defined in the subclasses
        """
        raise NotImplementedError

    @property
    def query_builder(self):
        """
        query builder class getter
        needs to be defined in the subclasses
        """
        raise NotImplementedError

    def __init__(self, instance, bz_api_key=None):
        """
        init stuff
        """
        super().__init__()
        self.instance = instance
        # substitute the default service Bugzilla API key
        # so the resulting Bugzilla audit log corresponds
        # to the acutal user requesting the operation
        if bz_api_key is not None:
            self._bz_api_key = bz_api_key

    def save(self):
        """
        generic save serving as class entry point
        which calls create or update handler to continue
        returns an updated instance (without saving)
        """
        return self.create() if self.instance.bz_id is None else self.update()

    def create(self):
        """
        create a bug underlying the model instance in Bugilla
        """
        bugzilla_query_builder = self.query_builder(self.instance)
        response = self.bz_conn.createbug(bugzilla_query_builder.query)
        self.instance.bz_id = int(response.id)
        if isinstance(self.instance, Flaw):
            # flaws are not fetched back from Bugzilla, so update the
            # bz_id and meta_attr locally according to the changes
            self.model.objects.filter(uuid=self.instance.uuid).update(
                bz_id=self.instance.bz_id,
                meta_attr=bugzilla_query_builder.meta_attr,
            )
        return self.instance

    def update(self):
        """
        update a bug underlying the model instance in Bugzilla

        only flaws are updated in Bugzilla - Bugzilla trackers are create-only
        (see TrackerBugzillaSaver)
        """
        bugzilla_query_builder = self.query_builder(self.instance)

        try:
            self.bz_conn.update_bugs(
                [self.instance.bz_id], bugzilla_query_builder.query
            )
        except requests.exceptions.HTTPError as e:
            # this is a heuristic at best, we know that the data we submit to
            # bugzilla has already been validated and are pretty sure that the
            # error is not due to the request being malformed, but it could be.
            # bugzilla returns a 400 error on concurrent updates even though
            # this is not the client's fault, and the HTTPError bubbled up
            # by requests / python-bugzilla doesn't contain the response
            # embedded into it, so all we can do is a string comparison.
            if "400" in str(e):
                raise DataInconsistencyException(
                    "Failed to write back to Bugzilla, this is likely due to a "
                    "concurrent update which Bugzilla does not support, "
                    "try again later."
                ) from e

            # reraise otherwise
            raise e

        # flaws are not fetched back from Bugzilla, so update the
        # meta_attr locally according to the changes
        self.model.objects.filter(uuid=self.instance.uuid).update(
            meta_attr=bugzilla_query_builder.meta_attr
        )
        return self.instance


class FlawBugzillaSaver(BugzillaSaver):
    """
    Bugzilla flaw bug save handler
    """

    @property
    def flaw(self):
        """
        concrete name shortcut
        """
        return self.instance

    @property
    def model(self):
        """
        Flaw model class getter
        """
        return Flaw

    @property
    def query_builder(self):
        """
        query builder class getter
        """
        return FlawBugzillaQueryBuilder

    def update(self):
        """
        update flaw in Bugzilla
        """
        # TODO flaws with multiple CVEs introduce a paradox behavior
        # when modifying a flaw the way that the CVE ID is removed as
        # in OSIDB it basically results in a flaw removal
        # so let us restrict it for now - should be rare
        if (
            self.model.objects.filter(bz_id=self.flaw.bz_id).count() > 1
            and not self.flaw.cve_id
        ):
            raise UnsaveableFlawError(
                "Unable to remove a CVE ID from a flaw with multiple CVEs "
                "due to an ambigous N to 1 OSIDB to Buzilla flaw mapping"
            )

        return super().update()
