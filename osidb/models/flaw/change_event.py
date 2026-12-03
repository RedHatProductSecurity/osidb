"""Internal latest-state change records, not a public history/delivery feed."""

from django.db import models
from django.db.models import Exists, OuterRef, Subquery
from pydantic_settings import BaseSettings, SettingsConfigDict

from osidb.models.fields import CVEIDField


class FlawWatermarkSettings(BaseSettings):
    """Flaw change-log read-source rollout control."""

    model_config = SettingsConfigDict(env_prefix="OSIDB_")

    # Read rollout only: retain the legacy timestamp writers for rollback.
    use_flaw_watermark: bool = False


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

    def changed_after(self, flaws, after):
        """Filter Flaws whose latest event is at or after the bound.

        The latest event timestamp reaches the bound exactly when some single
        event does, so a distinct candidate relation is enough and the latest
        value never has to be projected for every parent. Composable with
        changed_before: each bound constrains the same latest timestamp.
        """
        candidates = self.order_by().filter(updated_dt__gte=after)
        return flaws.filter(pk__in=Subquery(candidates.values("flaw_id").distinct()))

    def changed_before(self, flaws, before):
        """Filter Flaws whose latest event is at or before the bound.

        Every candidate must have event coverage, because the maximum over no
        events is NULL and must never accidentally qualify, and no event may be
        newer than the bound. Composable with changed_after.
        """
        events = self.order_by()
        return flaws.filter(
            Exists(events.filter(flaw_id=OuterRef("pk"))),
            ~Exists(events.filter(flaw_id=OuterRef("pk"), updated_dt__gt=before)),
        )

    def latest_per_flaw(self):
        """One event per Flaw: its latest, breaking timestamp ties by ID.

        Powers the /flaws/index ID/timestamp projection directly from the
        event table. The event table deliberately carries no row-level
        security: it only exposes Flaw UUIDs, the CVE ID captured with each
        event (which may briefly differ from the Flaw's current CVE ID, see
        docs/developer/DEVELOP.md), and change timestamps, never content.
        Rows are ordered by Flaw UUID. Orphaned events of deleted Flaws are
        removed by compaction.

        The DISTINCT ON selection runs in a subquery so that any subsequent
        filtering (such as excluding events without a CVE ID) applies to the
        already-selected latest events instead of resurrecting older ones.
        """
        latest = self.order_by("flaw_id", "-updated_dt", "-id").distinct("flaw_id")
        return self.filter(pk__in=latest.values("id")).order_by("flaw_id")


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
