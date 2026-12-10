"""Internal latest-state change records, not a public history/delivery feed."""

from django.db import models

from osidb.models.fields import CVEIDField


class FlawChangeEventQuerySet(models.QuerySet):
    def latest_for_flaw(self, uuid_or_flaw):
        """Return the latest visible event, breaking timestamp ties by ID, or None.

        For single-Flaw lookups; polling must use a set-based annotation instead
        of invoking this method once per result.
        """
        return (
            self.filter(flaw_id=getattr(uuid_or_flaw, "pk", uuid_or_flaw))
            .order_by("-updated_dt", "-id")
            .first()
        )


class FlawChangeEvent(models.Model):
    # Plain reference: no ORM relation, parent FK locks or deletion cascade.
    flaw_id = models.UUIDField()
    # The Flaw's CVE ID as of the event, copied by the writers so ID/timestamp
    # projections never need to join the RLS-protected Flaw table. A CVE change
    # appends a newer event, so the latest event normally carries the current
    # ID; the narrow READ COMMITTED windows where it can be stale are
    # documented in docs/developer/DEVELOP.md.
    cve_id = CVEIDField(unique=False)
    updated_dt = models.DateTimeField()

    objects = FlawChangeEventQuerySet.as_manager()

    class Meta:
        indexes = [
            models.Index(
                fields=["flaw_id", "-updated_dt", "-id"],
                name="flaw_event_latest_idx",
            ),
            models.Index(fields=["updated_dt", "flaw_id"], name="flaw_event_time_idx"),
        ]
