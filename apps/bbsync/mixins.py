from django.db import models

from .constants import SYNC_TO_BZ


class BugzillaSyncMixin(models.Model):
    """
    mixin for syncing the model to the Bugzilla

    the sync between Bugzilla and the internal DB is done in a way
    that the model is first stored to the Bugzilla and then fetched
    back from there to make sure that the timestaps are kept in sync
    (otherwise there might be a few seconds differences)

    this mixin does not directly call Model.save
    because it is done when fetched from Bugzilla
    """

    class Meta:
        abstract = True

    def save(self, *args, bbsync=False, **kwargs):
        """
        save the model and sync it to Bugzilla

        the sync is performed only when explicitly requested by the caller
        via the bbsync flag - this is how the write API endpoints signal a
        user-initiated change; collectors, signals and management commands
        save without the flag and thus perform just a regular save without
        syncing back to Bugzilla (which would echo the imported data)

        Bugzilla sync is also conditional based on environment variable
        """
        # complete the save before the sync
        super().save(*args, **kwargs)

        # check BBSync conditions are met
        # and eventually perform the sync
        if SYNC_TO_BZ and bbsync:
            self.bzsync(
                *args,
                bbsync=bbsync,
                **kwargs,
            )

    def bzsync(self, *args, **kwargs):
        """
        Bugzilla sync of a specific class instance
        """
        raise NotImplementedError(
            "Inheritants of BugzillaSyncMixin must implement the bzsync method"
        )
