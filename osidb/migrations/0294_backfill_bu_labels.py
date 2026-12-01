"""
Backfill the BU labels of all flaws touched since 2026-08-03 and of all flaws
still carrying an old *_bu label, migrating the contributors of the old labels
to the new team labels (OSIDB-5940).

Uses the live models as the historical ones do not implement
BULabel.sync_for_flaw nor the polymorphic label handling. Each batch runs in
its own transaction, so a failed run can be safely restarted.
"""

import logging
from collections import defaultdict
from datetime import datetime, timezone

from django.db import migrations, transaction
from django.db.models import Q

from osidb.helpers import bypass_rls

logger = logging.getLogger(__name__)

CUTOFF = datetime(2026, 8, 3, tzinfo=timezone.utc)
BATCH_SIZE = 500

# old VMautomate BU label name -> new PS product team it maps to
OLD_BU_TO_TEAM = {
    "ansible_bu": "linux_engineering_ansible_automation",
    "core_bu": "linux_engineering_ansible_automation",
    "hybrid_bu": "hybrid_platforms",
    "middleware_bu": "ibm_middleware",
    "portfolio_bu": "ecosystem_engineering",
    "ai_bu": "ai_products_lightwell",
}


def migrate_contributors(flaw, old_contributors: dict | None):
    """
    copy old *_bu label contributors to the new team labels with an empty
    contributor, logging every contributor which cannot be migrated
    """
    from osidb.models import BULabel

    if not old_contributors:
        return

    contributors = dict(old_contributors)
    # both map to the same team, core_bu wins
    if "core_bu" in contributors and "ansible_bu" in contributors:
        ansible_contributor = contributors.pop("ansible_bu")
        if ansible_contributor != contributors["core_bu"]:
            log_dropped(flaw, "ansible_bu", ansible_contributor, "core_bu conflict")

    for old_name, contributor in contributors.items():
        team = OLD_BU_TO_TEAM[old_name]
        label = BULabel.objects.filter(flaw=flaw, name=team).first()
        if label is None:
            log_dropped(flaw, old_name, contributor, f"no {team} label")
        elif not label.contributor:
            label.contributor = contributor
            label.save()
        elif label.contributor != contributor:
            log_dropped(
                flaw,
                old_name,
                contributor,
                f"{team} already has contributor {label.contributor}",
            )


def log_dropped(flaw, old_name, contributor, reason):
    logger.warning(
        "Contributor %s of %s on flaw %s (%s) not migrated: %s",
        contributor,
        old_name,
        flaw.uuid,
        flaw.cve_id,
        reason,
    )


@bypass_rls
def backfill_bu_labels(apps, schema_editor):
    import pghistory

    from osidb.models import BULabel, Flaw

    # snapshot before the sync deletes the old labels - contributor is not
    # tracked by pghistory, so it is not recoverable afterwards
    old_contributors_by_flaw = defaultdict(dict)
    for flaw_id, name, contributor in (
        BULabel.objects.filter(name__in=OLD_BU_TO_TEAM)
        .exclude(contributor="")
        .values_list("flaw_id", "name", "contributor")
    ):
        old_contributors_by_flaw[flaw_id][name] = contributor

    old_label_flaw_ids = BULabel.objects.filter(name__in=OLD_BU_TO_TEAM).values_list(
        "flaw_id", flat=True
    )

    # snapshot up front as the sync itself bumps local_updated_dt
    flaw_ids = list(
        Flaw.objects.filter(
            Q(local_updated_dt__gte=CUTOFF) | Q(uuid__in=old_label_flaw_ids)
        )
        .order_by("uuid")
        .values_list("uuid", flat=True)
    )

    with pghistory.context(
        user="OSIDB data migration 0294_backfill_bu_labels",
        source="migration",
        action="backfill_bu_labels",
    ):
        for start in range(0, len(flaw_ids), BATCH_SIZE):
            batch = flaw_ids[start : start + BATCH_SIZE]
            # the sync deletes the old labels, so the contributor
            # migration must run in the same transaction
            with transaction.atomic():
                for flaw in Flaw.objects.filter(uuid__in=batch):
                    BULabel.sync_for_flaw(flaw)
                    migrate_contributors(
                        flaw, old_contributors_by_flaw.get(flaw.uuid)
                    )
            logger.info(
                "Backfilled BU labels of %d/%d flaws",
                min(start + BATCH_SIZE, len(flaw_ids)),
                len(flaw_ids),
            )


class Migration(migrations.Migration):
    atomic = False

    dependencies = [
        ("osidb", "0293_backfill_affect_team"),
    ]

    operations = [
        migrations.RunPython(
            code=backfill_bu_labels,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
