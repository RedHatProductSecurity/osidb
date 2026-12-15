"""
W2 - repair flaws whose stored workflow classification drifted away from what
the classifier computes.

Several defects let a flaw's inputs change without the flaw being
re-classified, or let a concurrent write clobber a classification that had
already been computed (the lost update fixed by 0276/30ce9059, the
``update_fields`` narrowing, and the uncompensated bulk writes in
``Tracker.relink_affects``). Those write paths are now closed, so the drift
stops growing - but every flaw that already drifted still carries a wrong
``workflow_name``/``workflow_state`` today. 0276 only repaired flaws that
should be ``REJECTED/DONE``; this migration covers the rest.

Scope was taken from two full ``check_workflow_drift`` runs on 2026-12-18
(stage and UAT). Run that command before and after this migration: it is
read-only, it classifies exactly the way this migration does, and its bucket
counts are the baseline this was scoped against.


WHAT THIS REPAIRS, AND WHAT IT DELIBERATELY DOES NOT
----------------------------------------------------

There is a single rule, and everything below follows from it:

    repair a drifted flaw only when the repair cannot take it out of DONE,
    and only when the live classifier is allowed to touch it at all.

That admits exactly three populations:

  * flaws that have a Jira task but were never classified (stored columns
    empty) - unambiguous, nothing to lose,
  * flaws whose stored state is not DONE and is wrong - the population
    0281_realign_manual_embargoed_workflows already set the precedent for.
    Note this *includes* flaws that climb into DONE, which is a correction,
    not a regression; 0281 did the same,
  * flaws stored as DONE where only the *workflow name* is wrong and the
    computed state is still DONE. These are pure relabels - on UAT, mostly
    CRITICAL flaws left in MANUAL after ``impact is critical`` was dropped
    from MANUAL's conditions with no backfill. Nothing closes or reopens.

and it excludes the two populations that need a human decision:

  * flaws stored as DONE that the classifier would move *out* of DONE. On UAT
    that is 34 flaws. Repairing them reopens closed work, which is a product
    decision, not a data-integrity one.
  * every flaw frozen by the reclassification cutoff
    (``Flaw._skip_reclassification``), regardless of what the repair would do
    to it. On UAT that is 5,919 flaws, 5,801 of which would leave DONE and
    5,085 of which would fall all the way back to NEW. The cutoff exists
    precisely to stop that. A migration built from the 0281 template calls
    ``WorkflowFramework.classify()`` directly, which does **not** consult
    ``_skip_reclassification`` - that gate lives one layer up in
    ``adjust_classification`` - so the exclusion has to be made explicitly
    here or it silently does not happen.

Both excluded populations are counted and logged, so the run output is the
handover to whoever owns the cutoff policy.


THE CUTOFF IS READ FROM THE ENVIRONMENT
---------------------------------------

``WORKFLOW_RECLASSIFICATION_START_DATE`` comes from
``OSIDB_WORKFLOW_RECLASSIFICATION_START_DATE`` at import time. Where it is
unset, *nothing* registers as frozen and the frozen exclusion above quietly
becomes a no-op - the migration would look like it ran clean while overriding
the policy. Rather than depend on a container passing a variable through, an
unset cutoff makes this migration skip every stored-DONE flaw outright. The
non-DONE repair, which is the bulk of the value and carries no policy
question, still runs.


WHY A CONDITIONAL update() AND NOT save()
------------------------------------------

A full ``Flaw.save()`` runs the whole mixin chain, which includes
``JiraTaskSyncMixin`` - it transitions the Jira task whenever
``workflow_state`` changes. Repairing hundreds of flaws through ``save()``
would move hundreds of Jira tickets as a side effect of a data migration. A
queryset ``update()`` writes the columns and fires no signals, so the
timestamps this migration cares about have to be set by hand. Same reasoning,
and the same six columns, as 0281.


THE SERVICE STAYS UP WHILE THIS RUNS
-------------------------------------

The repair takes 15-20 minutes and nothing stops flaw writers for that long.
Between reading a flaw and writing its repair, another writer can commit a
classification change to that same row. An unconditional write would replace
it - and replace the ``classification_meta`` entry it appended - with this
migration's older snapshot. Wrapping the batch in a transaction does not help:
under READ COMMITTED a plain ``SELECT`` takes no lock.

So every repair is a conditional write. The ``UPDATE`` carries a ``WHERE``
clause repeating the ``workflow_name``, ``workflow_state`` and ``updated_dt``
this pass read *before* classifying. If any of them moved, the statement
matches zero rows and the other writer's change stands. Condition and write
are one statement, so nothing can slip between them and no row has to be
locked - which also means this never blocks a live writer.

A flaw whose write loses that race is retried, not dropped: re-read,
re-classified and re-attempted, up to ``MAX_WRITE_ATTEMPTS`` passes. Usually
the retry finds it already correct, because the concurrent writer's ``save()``
ran this same classifier through ``adjust_classification()``. A writer that
bypasses ``save()`` - a raw ``update()`` or ``bulk_update`` - does not
re-classify, and that is the case the retry exists for. Anything still
contended when the attempts run out is logged by uuid rather than dropped
silently.


RUNTIME - THIS MIGRATION BLOCKS THE DEPLOY
-------------------------------------------

Drift cannot be found in SQL; every flaw with a Jira task has to be run
through the classifier to know whether it drifted. That is the same work
``check_workflow_drift`` does, at roughly 100 flaws/s, so on a database the
size of UAT or stage expect **15-20 minutes**. The migration is deliberately
``atomic = False`` and each repair commits on its own, so it never holds a
transaction open across that run and a failure part way through leaves the
repairs already made. Re-running is safe: the second pass re-classifies, finds
the repaired flaws now agree, and does nothing to them.

NOTE: like 0281 and 0266 this uses the real ``Flaw`` model and the workflow
framework rather than historical models, because classification is runtime
business logic that only exists on the concrete model.
"""

import logging
from collections import defaultdict

from django.db import migrations
from django.utils import timezone

from apps.workflows.constants import WORKFLOW_RECLASSIFICATION_START_DATE
from osidb.helpers import bypass_rls

logger = logging.getLogger(__name__)

BATCH_SIZE = 500

# how many times a flaw whose conditional write lost a race is re-read,
# re-classified and re-attempted. The contention window is a few seconds, so
# the retry set is tiny and empties on the first extra pass in practice; the
# third is there so a repeatedly-written flaw is not given up on too early.
MAX_WRITE_ATTEMPTS = 3

# the columns adjust_classification() would have written, plus the two
# timestamps its pre_save hook would have refreshed - a queryset update()
# runs neither
UPDATED_FIELDS = [
    "workflow_name",
    "workflow_state",
    "classification_meta",
    "resolved_dt",
    "updated_dt",
    "local_updated_dt",
]

DONE = "DONE"


def _repair_batch(flaw_ids, framework, cutoff_known, stats, first_pass):
    """
    Classify one batch of flaws and conditionally write the ones that drifted.

    Returns the uuids whose write lost a race with a concurrent writer, for
    the caller to retry. Counters land in ``stats``; the ones describing the
    population as a whole are only counted on the first pass, so a retry
    cannot double-count a flaw the first pass already scanned.

    There is deliberately no transaction around the batch. Each conditional
    ``UPDATE`` is atomic on its own, while a transaction spanning the batch
    would hold a row lock on every repaired flaw until the batch ended -
    seconds of blocking live writers, bought for no extra safety.
    """
    from apps.workflows.tracking import add_classification_change, create_change_record
    from osidb.models import Flaw

    contended = []

    for flaw in Flaw.objects.filter(uuid__in=flaw_ids):
        if first_pass:
            stats["scanned"] += 1

        # read the concrete columns rather than flaw.classification: that
        # property returns a jsonb annotation Postgres built when the row was
        # fetched, and reading it is the stale getter trap this whole
        # investigation turned on
        old_classification = {
            "workflow": flaw.workflow_name,
            "state": flaw.workflow_state,
        }
        # the row as it looked when the classification below was computed from
        # it - the conditional write refuses to land if any of this moved
        seen_updated_dt = flaw.updated_dt

        result = framework.classify(flaw)
        if result is None:
            # task_key was excluded by the caller, and DEFAULT has no
            # conditions, so no workflow accepting the flaw should be
            # impossible - count it rather than hide it
            stats["skipped_unclassifiable"] += 1
            continue

        workflow, state = result
        new_classification = {"workflow": workflow.name, "state": state.name}

        if new_classification == old_classification:
            if first_pass:
                stats["matched"] += 1
            else:
                # the writer we lost the race to put this right itself: its
                # save() runs adjust_classification(), which is this same
                # classifier. Nothing left to repair.
                stats["resolved_by_concurrent_write"] += 1
            continue

        was_done = old_classification["state"] == DONE
        is_done = new_classification["state"] == DONE

        if was_done:
            # the two exclusions, in this order: a frozen flaw is out of scope
            # whatever the repair would do to it, and is reported as frozen
            # rather than as a reopen
            if not cutoff_known or flaw._skip_reclassification():
                stats["skipped_frozen"] += 1
                continue
            if not is_done:
                # reopening closed work is a product decision
                stats["skipped_would_leave_done"] += 1
                continue

        add_classification_change(
            flaw,
            create_change_record(
                old_classification,
                new_classification,
                instance=flaw,
                framework=framework,
            ),
        )
        flaw.classification = new_classification

        # Mirror adjust_classification()'s resolved_dt handling: stamp it when
        # entering DONE, clear it whenever the flaw is not DONE. A DONE -> DONE
        # relabel hits neither branch, so a flaw keeps the date it was actually
        # resolved on.
        now = timezone.now()
        if is_done and not was_done:
            flaw.resolved_dt = now
        elif not is_done:
            flaw.resolved_dt = None

        # Bump timestamps so incremental consumers (changed_after reads
        # local_updated_dt) notice the correction; a queryset update() skips
        # the pre_save hook that would normally refresh them. updated_dt is
        # stored with whole-second precision to match the rest of the codebase
        # (TrackingMixin.save truncates microseconds) and the exact
        # mid-air-collision comparison, so a client that truncates updated_dt
        # to seconds does not hit a false collision.
        flaw.updated_dt = now.replace(microsecond=0)
        flaw.local_updated_dt = now

        # Compare-and-swap: this writes the row only while it still holds the
        # classification this repair was computed from. If a live writer got
        # there first the statement matches nothing, their change survives, and
        # the flaw goes back to the caller to be looked at again.
        written = Flaw.objects.filter(
            uuid=flaw.uuid,
            workflow_name=old_classification["workflow"],
            workflow_state=old_classification["state"],
            updated_dt=seen_updated_dt,
        ).update(**{field: getattr(flaw, field) for field in UPDATED_FIELDS})

        if written:
            stats["repaired"] += 1
        else:
            contended.append(flaw.uuid)

    return contended


@bypass_rls
def repair_drifted_workflow_classification(apps, schema_editor):
    import pghistory

    from apps.workflows.workflow import WorkflowFramework
    from osidb.models import Flaw

    framework = WorkflowFramework()

    # An unset cutoff makes _skip_reclassification() return False for every
    # flaw, which would turn the frozen exclusion into a no-op without saying
    # so. Fall back to leaving all stored-DONE flaws alone in that case.
    cutoff_known = WORKFLOW_RECLASSIFICATION_START_DATE is not None
    if cutoff_known:
        logger.info(
            "Reclassification cutoff is %s; DONE flaws created before it are frozen "
            "and will be left alone",
            WORKFLOW_RECLASSIFICATION_START_DATE.date().isoformat(),
        )
    else:
        logger.warning(
            "OSIDB_WORKFLOW_RECLASSIFICATION_START_DATE is not set in this "
            "environment, so no flaw can be identified as frozen. Skipping ALL "
            "flaws stored as DONE rather than risk re-classifying flaws the "
            "cutoff policy protects. Non-DONE flaws are still repaired."
        )

    # a flaw with no task_key is never classified - classify() returns None for
    # it - so there is nothing to compare it against. Materialise the uuids up
    # front rather than iterating a cursor we then write through, and order by
    # uuid so a resumed run walks the table the same way.
    flaw_ids = list(
        Flaw.objects.exclude(task_key="")
        .order_by("uuid")
        .values_list("uuid", flat=True)
    )

    stats = defaultdict(int)
    contended = []

    with pghistory.context(
        user="OSIDB data migration 0298_repair_drifted_workflow_classification",
        source="migration",
        action="repair_drifted_workflow_classification",
    ):
        for start in range(0, len(flaw_ids), BATCH_SIZE):
            contended += _repair_batch(
                flaw_ids[start : start + BATCH_SIZE],
                framework,
                cutoff_known,
                stats,
                first_pass=True,
            )
            logger.info(
                "Workflow drift repair: scanned %d/%d, repaired %d",
                stats["scanned"],
                len(flaw_ids),
                stats["repaired"],
            )

        # Flaws a live writer changed between our read and our write. Their
        # conditional write refused to land, so nothing of theirs was lost -
        # but the flaw may well still be drifted, and no later pass is coming
        # for it. Re-read and re-attempt instead of writing it off.
        for attempt in range(2, MAX_WRITE_ATTEMPTS + 1):
            if not contended:
                break

            logger.info(
                "Workflow drift repair: %d flaw(s) were written by someone else "
                "mid-repair and were left alone; re-reading them (attempt %d of %d).",
                len(contended),
                attempt,
                MAX_WRITE_ATTEMPTS,
            )

            retry, contended = contended, []
            for start in range(0, len(retry), BATCH_SIZE):
                contended += _repair_batch(
                    retry[start : start + BATCH_SIZE],
                    framework,
                    cutoff_known,
                    stats,
                    first_pass=False,
                )

    logger.info(
        "Workflow drift repair finished. Scanned %d flaw(s) with a Jira task: "
        "%d already correct, %d repaired.",
        stats["scanned"],
        stats["matched"],
        stats["repaired"],
    )
    if stats["resolved_by_concurrent_write"]:
        logger.info(
            "Workflow drift repair found %d flaw(s) already corrected by a "
            "concurrent writer while it ran; they needed no repair.",
            stats["resolved_by_concurrent_write"],
        )
    if stats["skipped_frozen"] or stats["skipped_would_leave_done"]:
        logger.warning(
            "Workflow drift repair left %d drifted flaw(s) untouched on purpose: "
            "%d frozen by the reclassification cutoff, %d that would have been "
            "moved out of DONE. Both need an explicit decision from whoever owns "
            "the cutoff policy; run check_workflow_drift for the per-flaw detail.",
            stats["skipped_frozen"] + stats["skipped_would_leave_done"],
            stats["skipped_frozen"],
            stats["skipped_would_leave_done"],
        )
    if contended:
        logger.warning(
            "Workflow drift repair could not repair %d flaw(s) in %d attempts "
            "because another writer kept changing them mid-repair; their changes "
            "were kept and ours dropped. Re-running this migration, or "
            "check_workflow_drift, will say whether any of them is still "
            "drifted. uuids: %s",
            len(contended),
            MAX_WRITE_ATTEMPTS,
            ", ".join(str(uuid) for uuid in contended),
        )
    if stats["skipped_unclassifiable"]:
        logger.error(
            "Workflow drift repair found %d flaw(s) with a Jira task that no "
            "workflow accepted - this should be impossible, investigate.",
            stats["skipped_unclassifiable"],
        )


class Migration(migrations.Migration):
    # no transaction around the run: this walks every flaw with a Jira task
    # through the classifier and takes 15-20 minutes on a production-sized
    # database, while the service keeps writing. Each repair is a single
    # conditional UPDATE and commits on its own.
    atomic = False

    dependencies = [
        ("osidb", "0297_backfill_tracker_ps_component"),
    ]

    operations = [
        migrations.RunPython(
            code=repair_drifted_workflow_classification,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
