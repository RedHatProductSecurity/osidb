import pghistory
from django.contrib.postgres.indexes import GinIndex
from django.core.exceptions import ObjectDoesNotExist
from django.db import models

from osidb.mixins import TrackingMixin, TrackingMixinManager
from osidb.models.abstract import CVSS
from osidb.query_sets import CustomQuerySetUpdatedDt
from osidb.watermark_triggers import track_flaw_changes

from .flaw import Flaw


class FlawCVSSManager(TrackingMixinManager):
    @staticmethod
    def create_cvss(flaw, issuer, version, **extra_fields):
        """return a new CVSS or update an existing CVSS without saving"""

        try:
            cvss = FlawCVSS.objects.get(flaw=flaw, issuer=issuer, version=version)

            for attr, value in extra_fields.items():
                setattr(cvss, attr, value)
            return cvss

        except ObjectDoesNotExist:
            return FlawCVSS(flaw=flaw, issuer=issuer, version=version, **extra_fields)


@track_flaw_changes(
    exclude=(
        "acl_read",
        "acl_write",
        "embargoed",
        "created_dt",
        "updated_dt",
        "last_validated_dt",
    ),
)
@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(),
    pghistory.DeleteEvent(),
    model_name="FlawCVSSAudit",
)
class FlawCVSS(CVSS):
    flaw = models.ForeignKey(
        Flaw, on_delete=models.CASCADE, blank=True, related_name="cvss_scores"
    )

    objects = FlawCVSSManager.from_queryset(CustomQuerySetUpdatedDt)()

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["flaw", "version", "issuer"], name="unique CVSS of a Flaw"
            ),
        ]
        indexes = TrackingMixin.Meta.indexes + [
            GinIndex(fields=["acl_read"]),
            GinIndex(fields=["acl_write"], name="osidb_flawcvss_acl_write_gin"),
        ]

    def sync_to_trackers(self, jira_token, jira_email):
        """Sync this CVSS in the related Jira trackers."""
        from osidb.models.tracker import Tracker

        for affect in self.flaw.affects.all():
            if affect.is_community:
                continue

            tracker = affect.tracker
            if (
                tracker
                and not tracker.is_closed
                and tracker.type == Tracker.TrackerType.JIRA
            ):
                # default save already sync with Jira when needed
                tracker.save(jira_token=jira_token, jira_email=jira_email)
