"""
Give the review-needed label to the critical flaws currently in the REVIEW
workflow. The REVIEW workflow no longer depends on the critical impact
so without the label they would fall out of it.

Uses the live models as the historical ones do not implement
the polymorphic label handling.
"""

import logging

from django.db import migrations, transaction

from osidb.helpers import bypass_rls

logger = logging.getLogger(__name__)

BATCH_SIZE = 500
LABEL = "review-needed"


@bypass_rls
def backfill_review_needed_labels(apps, schema_editor):
    import pghistory

    from osidb.models import Flaw, Impact, WorkflowLabel

    flaw_ids = list(
        Flaw.objects.filter(workflow_name="REVIEW", impact=Impact.CRITICAL)
        .exclude(labels__name=LABEL)
        .order_by("uuid")
        .values_list("uuid", flat=True)
    )

    with pghistory.context(
        user="OSIDB data migration 0295_backfill_review_needed_labels",
        source="migration",
        action="backfill_review_needed_labels",
    ):
        for start in range(0, len(flaw_ids), BATCH_SIZE):
            batch = flaw_ids[start : start + BATCH_SIZE]
            with transaction.atomic():
                for flaw in Flaw.objects.filter(uuid__in=batch):
                    WorkflowLabel.objects.get_or_create(
                        flaw=flaw,
                        name=LABEL,
                    )
            logger.info(
                "Backfilled review-needed labels of %d/%d flaws",
                min(start + BATCH_SIZE, len(flaw_ids)),
                len(flaw_ids),
            )


class Migration(migrations.Migration):
    atomic = False

    dependencies = [
        ("osidb", "0294_backfill_bu_labels"),
    ]

    operations = [
        migrations.RunPython(
            code=backfill_review_needed_labels,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
