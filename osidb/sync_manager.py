import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

import pghistory
from celery.exceptions import Ignore
from celery.utils.log import get_task_logger
from django.conf import settings
from django.db import connection, models, transaction
from django.db.models import F, Q
from django.utils import timezone
from rhubarb.tasks import LockableTaskWithArgs

from config.celery import app
from osidb.core import set_user_acls

logger = get_task_logger(__name__)


@contextmanager
def pghistory_context(
    action: str,
    celery_task_id: str,
    *,
    source: str = "celery",
    user: str = "celery_task",
    **extra_context: Any,
) -> Iterator[None]:
    ctx = {"source": source, "user": user, "action": action, **extra_context}
    if celery_task_id:
        ctx["celery_task_id"] = celery_task_id
    with pghistory.context(**ctx):
        yield


class SyncManager(models.Model):
    """
    Model to handle synchronization of some OSIDB data with external system like Bugzilla
    or Jira. Its purpose is to handle scheduling Celery tasks, storing meta-data about when those
    tasks were processed, and re-scheduling tasks when necessary.

    The philosophy:
    - Provide visibility (when and how many times a task ran or failed, why it failed).
    - Straightforward (short implementation, easy to understand, errors not obscured
                       or masked by complicated logic).
    - Queue in order (SyncManager tries to send tasks to Celery without reordering,
                      which happens only on retries).
    - The queued tasks should be idempotent or close to idempotent
        (it shouldn't matter if a task fails or if it runs multiple times, the end
         result should be the same in the end).

    Models inheriting from this one should be marked as `proxy = True` in their `Meta`
    class.
    """

    class SyncManagerMode:
        """
        SyncManager modes:
        - DEFAULT: No special handling.
        - EXCLUSIVE: Only one task can run at a time. If a task is already running,
          the new task will be scheduled with a countdown
        """

        DEFAULT = 0
        EXCLUSIVE = 1

    MAX_CONSECUTIVE_FAILURES = 5
    MAX_SCHEDULE_DELAY = timedelta(hours=24)
    MAX_RUN_LENGTH = timedelta(hours=1)
    FAIL_RESCHEDULE_DELAY = timedelta(minutes=5)
    MODE = SyncManagerMode.DEFAULT
    COUNTDOWN = 60  # Default countdown for exclusive mode

    name = models.CharField(max_length=None)
    sync_id = models.CharField(max_length=None)
    last_scheduled_dt = models.DateTimeField(blank=True, null=True)
    last_started_dt = models.DateTimeField(blank=True, null=True)
    last_finished_dt = models.DateTimeField(blank=True, null=True)
    last_failed_dt = models.DateTimeField(blank=True, null=True)
    last_failed_reason = models.TextField(blank=True, null=True)  # noqa: DJ001
    last_consecutive_failures = models.IntegerField(default=0)
    permanently_failed = models.BooleanField(default=False)
    last_rescheduled_dt = models.DateTimeField(blank=True, null=True)
    last_rescheduled_reason = models.TextField(blank=True, null=True)  # noqa: DJ001
    last_consecutive_reschedules = models.IntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["name", "sync_id"],
                name="unique_name_sync_id_sync_manager",
            )
        ]

    def __str__(self):
        self.refresh_from_db()
        result = ""
        result += f"Sync ID: {self.sync_id}\n"
        result += f"Manager: {self.name}\n"
        result += f"Scheduled: {self.last_scheduled_dt}\n"
        result += f"Started: {self.last_started_dt}\n"
        result += f"Finished: {self.last_finished_dt}\n"
        result += f"Failed: {self.last_failed_dt}\n"
        result += f"Failed consecutive: {self.last_consecutive_failures}\n"
        result += f"Failed reason: {self.last_failed_reason}\n"
        result += f"Rescheduled: {self.last_rescheduled_dt}\n"
        result += f"Rescheduled consecutive: {self.last_consecutive_reschedules}\n"
        result += f"Rescheduled reason: {self.last_rescheduled_reason}\n"
        return result

    @staticmethod
    def sync_task(*args, **kwargs):
        """
        Override this method with a Celery task to perform external data synchronization.
        """
        raise NotImplementedError("Sync task not implemented.")

    def update_synced_links(self):
        """
        Override this task to update links from updated models to this sync manager.
        """
        # NOTE: The link already exists but is implicit: given a manager name
        # and a sync_id one can fetch all succeeded/failed/etc. sync managers
        # in e.g. the past 24h with a single query:
        # SyncManager.objects.filter(
        #     name="BZTrackerDownloadManager",
        #     sync_id="12345",
        #     last_finished_dt__gte=timezone.now() - timedelta(hours=24),
        # )
        return NotImplemented

    @classmethod
    def check_conflicting_sync_managers(
        cls, sync_id, celery_task, related_managers: list[type["SyncManager"]]
    ):
        """
        Override this method to check for conflicting sync managers.
        """
        raise NotImplementedError("Conflicting sync managers check not implemented.")

    @classmethod
    def schedule(cls, sync_id, *args, schedule_options=None, **kwargs):
        """
        Schedule sync_task to Celery queue.

        :param sync_id: Unique ID for synchronized data object.
        :param schedule_options: Dictionary of options to pass to apply_async
        """

        if schedule_options is None:
            schedule_options = {}

        if cls.MODE != cls.SyncManagerMode.EXCLUSIVE:
            # No dedup decision to make, no need for locking.
            SyncManager.objects.get_or_create(name=cls.__name__, sync_id=sync_id)
            cls._enqueue(sync_id, *args, schedule_options=schedule_options, **kwargs)
            return

        _, created = SyncManager.objects.get_or_create(
            name=cls.__name__, sync_id=sync_id
        )

        if not created:
            if cls.is_scheduled(sync_id):
                # A fresh schedule or a pending reschedule already
                # exists (e.g. a previous call already deferred a
                # retry) - queuing another one here would just be a
                # duplicate task.
                logger.info(f"{cls.__name__} {sync_id}: Already scheduled, skipping")
                return

            if cls.is_in_progress(sync_id):
                countdown = schedule_options.get("countdown", cls.COUNTDOWN)
                logger.info(
                    f"{cls.__name__} {sync_id}: Task already in progress"
                    f", postponing for {countdown} seconds"
                )
                # Copy so we don't mutate the caller's dict.
                reschedule_options = {**schedule_options, "countdown": countdown}
                cls.reschedule(
                    sync_id,
                    "Task already in progress",
                    *args,
                    schedule_options=reschedule_options,
                    **kwargs,
                )
                return

        cls._enqueue(sync_id, *args, schedule_options=schedule_options, **kwargs)

    @classmethod
    def _enqueue(cls, sync_id, *args, schedule_options=None, **kwargs):
        """
        Record the schedule timestamp and actually put sync_task on the
        Celery queue, bypassing the EXCLUSIVE-mode dedup checks in
        schedule(). Used both for genuinely new schedules and by
        reschedule(), which has already decided a new run is warranted.

        Requires a SyncManager row for (cls.__name__, sync_id) to already
        exist - the update()/get() below don't create one. Callers must
        get_or_create() it first, as schedule() and reschedule() do.
        """
        if schedule_options is None:
            schedule_options = {}

        SyncManager.objects.filter(name=cls.__name__, sync_id=sync_id).update(
            last_scheduled_dt=timezone.now()
        )

        # Create model linkage if possible to make checking for conflicting
        # sync managers possible
        manager = cls.objects.get(name=cls.__name__, sync_id=sync_id)
        manager.update_synced_links()

        def schedule_task():
            try:
                cls.sync_task.apply_async(
                    args=[sync_id, *args],
                    kwargs=kwargs | {"object_id": sync_id},
                    **schedule_options,
                )
            except AttributeError:
                raise NotImplementedError(
                    "Sync task not implemented or not implemented as Celery task."
                )
            logger.info(f"{cls.__name__} {sync_id}: Sync scheduled")

        # Avoid race condition by ensuring the task is scheduled after the
        # transaction so that the manager instance actually exists
        transaction.on_commit(schedule_task)

    @classmethod
    def started(
        cls,
        sync_id,
        celery_task,
        related_managers: list[type["SyncManager"]] | None = None,
    ):
        """
        This method has to be called at the beginning of the sync_task.

        :param sync_id: Unique ID for synchronized data object.
        :param celery_task: Associated Celery task.
        :param related_managers: Optional related managers which should be checked for conflicts
        """

        if related_managers is None:
            related_managers = []

        try:
            cls.check_conflicting_sync_managers(sync_id, celery_task, related_managers)
        except NotImplementedError:
            logger.info(
                f"{cls.__name__} {sync_id}: "
                "Conflicting sync managers check not implemented"
            )

        manager = cls.objects.get(name=cls.__name__, sync_id=sync_id)

        # Check if task should really run, maybe it was scheduled more times
        # and already executed? In that case revoke it.
        if (
            manager.last_started_dt is not None
            and manager.last_started_dt >= manager.last_scheduled_dt
        ):
            manager.revoke_sync_task(celery_task)

        SyncManager.objects.filter(name=cls.__name__, sync_id=sync_id).update(
            last_started_dt=timezone.now()
        )
        logger.info(f"{cls.__name__} {sync_id}: Sync started")

    @classmethod
    def finished(cls, sync_id):
        """
        This method has to be called when sync_task finishes successfully.

        :param sync_id: Unique ID for synchronized data object.
        """
        manager = cls.objects.get(name=cls.__name__, sync_id=sync_id)
        manager.update_synced_links()

        SyncManager.objects.filter(name=cls.__name__, sync_id=sync_id).update(
            last_finished_dt=timezone.now(),
            last_consecutive_failures=0,
            last_consecutive_reschedules=0,
            permanently_failed=False,
        )
        logger.info(f"{cls.__name__} {sync_id}: Sync finished successfully")

    @classmethod
    def failed(cls, sync_id, exception, permanent=False):
        """
        This method has to be called when sync_task fails.

        :param sync_id: Unique ID for synchronized data object.
        :param exception: Exception which caused the failure.
        :param permanent: Set to True if problem cannot be solved by running sync_task later.
        """
        manager = cls.objects.get(name=cls.__name__, sync_id=sync_id)
        manager.update_synced_links()

        updated_last_consecutive_failures = manager.last_consecutive_failures + 1
        updated_permanently_failed = False
        if (
            manager.last_consecutive_failures >= manager.MAX_CONSECUTIVE_FAILURES
            or permanent
        ):
            updated_permanently_failed = True

        error_msg = str(exception).strip()
        SyncManager.objects.filter(name=cls.__name__, sync_id=sync_id).update(
            last_failed_dt=timezone.now(),
            last_failed_reason=error_msg,
            last_consecutive_failures=updated_last_consecutive_failures,
            last_consecutive_reschedules=0,
            permanently_failed=updated_permanently_failed,
        )
        failure_type = "permanently" if updated_permanently_failed else "temporarily"
        logger.error(
            f"{cls.__name__} {sync_id}: Sync failed {failure_type} "
            f"({exception.__class__.__name__}: {error_msg})"
        )
        raise exception

    def revoke_sync_task(self, celery_task):
        """
        Revoke sync_task.

        :param celery_task: Associated Celery task.
        """
        self.update_synced_links()

        celery_task.send_event("task-revoked")
        logger.info(f"{self.__class__.__name__} {self.sync_id}: Revoked")
        raise Ignore

    @classmethod
    def reschedule(cls, sync_id, reason, *args, **kwargs):
        """
        Schedule sync_task to Celery queue again for a reason.

        :param sync_id: Unique ID for synchronized data object.
        :param reason: Description for a reason why the sync_task was re-scheduled.
        :param schedule_options: Dictionary of options to pass to apply_async
        """

        manager = SyncManager.objects.get(name=cls.__name__, sync_id=sync_id)
        updated_last_consecutive_reschedules = manager.last_consecutive_reschedules + 1

        SyncManager.objects.filter(name=cls.__name__, sync_id=sync_id).update(
            last_rescheduled_dt=timezone.now(),
            last_rescheduled_reason=reason,
            last_consecutive_reschedules=updated_last_consecutive_reschedules,
        )
        if cls.MODE == cls.SyncManagerMode.EXCLUSIVE:
            # Bypass schedule()'s EXCLUSIVE dedup check: we've just
            # recorded the reschedule above, so this must actually
            # enqueue the task.
            cls._enqueue(sync_id, *args, **kwargs)
        else:
            # Non-EXCLUSIVE managers may override schedule() with their
            # own policy (e.g. BZSyncManager's duplicate-schedule window
            # and mandatory countdown=20) that a bare _enqueue() would
            # skip.
            cls.schedule(sync_id, *args, **kwargs)
        logger.info(f"{cls.__name__} {sync_id}: Sync re-scheduled ({reason})")

    @classmethod
    def check_for_reschedules(cls):
        """
        This method needs to be called occasionally to check if any of the existing sync managers
        need to re-schedule tasks for any reason (like previous failure).
        """
        sync_managers = SyncManager.objects.filter(name=cls.__name__)
        processed = set()

        def reschedule(sm_fields, msg=None, msg_fn=None):
            for sm in sm_fields:
                sync_id = sm["sync_id"]
                if sync_id in processed:
                    continue

                reason = msg_fn(sm) if msg_fn is not None else msg
                cls.reschedule(sync_id, reason)
                processed.add(sync_id)

        # TODO: Find a cause and remove this workaround OSIDB-3131
        # TODO: Should be fixed, check from time to time to see if this problem is logged
        started_not_scheduled_ids = sync_managers.filter(
            last_scheduled_dt__isnull=True, last_started_dt__isnull=False
        ).values_list("sync_id", flat=True)

        for sync_id in started_not_scheduled_ids:
            logger.info(
                f"{cls.__name__} {sync_id}: "
                f"Started but not scheduled, this should NEVER happen"
            )

            processed.add(sync_id)

        # SCHEDULED, DID NOT START
        # 1) Scheduled at least once before
        # 2) Scheduled for more than the delay below
        # 3) Not started after scheduled (or ever)
        #
        #      |        delay        |
        #      |----------------------|---//-------?
        #  Scheduled                 NOW        Started
        #
        # For EXCLUSIVE-mode managers this bucket also catches runs whose
        # lock-rejected duplicate (LockableTaskWithArgs drops contended
        # runs outright, no Celery retry) bumped last_scheduled_dt past
        # last_started_dt while the original run was genuinely stuck
        # (crashed holding the lock): that pushes the row out of the
        # STARTED, DID NOT FINISH bucket below and into this one. Recover
        # those on the MAX_RUN_LENGTH timescale already used to declare a
        # run stuck, instead of the full MAX_SCHEDULE_DELAY meant for
        # plain broker-delivery backlogs.
        schedule_not_started_delay = (
            cls.MAX_RUN_LENGTH
            if cls.MODE == cls.SyncManagerMode.EXCLUSIVE
            else cls.MAX_SCHEDULE_DELAY
        )
        scheduled_not_started = sync_managers.filter(
            Q(last_started_dt__isnull=True)
            | Q(last_started_dt__lt=F("last_scheduled_dt")),
            last_scheduled_dt__isnull=False,
            last_scheduled_dt__lt=timezone.now() - schedule_not_started_delay,
        ).values("sync_id")

        reschedule(
            scheduled_not_started,
            "Sync did not start after the schedule delay",
        )

        # STARTED, DID NOT FINISH
        # 1) Started at least once before
        # 2) Running for more than MAX_RUN_LENGTH
        # 3) Not finish after it started (or ever)
        # 4) Not failed after it started (or ever)
        # 5) Not scheduled after started
        #
        #     |       MAX_RUN_LENGTH          |
        #     |-------------------------------|---//-------------?----------------?
        #  Started                           NOW         Success / Failure     Scheduled
        #
        started_not_finished = sync_managers.filter(
            Q(last_finished_dt__isnull=True)
            | Q(last_finished_dt__lt=F("last_started_dt")),
            Q(last_failed_dt__isnull=True) | Q(last_failed_dt__lt=F("last_started_dt")),
            last_started_dt__isnull=False,
            last_started_dt__lt=timezone.now() - cls.MAX_RUN_LENGTH,
            last_scheduled_dt__lt=F("last_started_dt"),
        ).values("sync_id")

        reschedule(
            started_not_finished,
            "Sync did not finish after MAX_RUN_LENGTH",
        )

        # STARTED, FAILED, NOT PERMANENTLY
        # 1) Started at least once before
        # 2) Failed recently
        # 3) Not permanent failure
        # 4) Failed more than FAIL_RESCHEDULE_DELAY ago
        # 5) Was not scheduled after last failure
        #
        #                 |     FAIL_RESCHEDULE_DELAY    |
        #     |-----------|------------------------------|---//----------?
        #  Started      Fail (not permanent?)           NOW          Scheduled
        #
        started_failed_not_permanently = sync_managers.filter(
            last_started_dt__isnull=False,
            last_consecutive_failures__gt=0,
            permanently_failed=False,
            last_failed_dt__lt=timezone.now() - cls.FAIL_RESCHEDULE_DELAY,
            last_scheduled_dt__lt=F("last_failed_dt"),
        ).values("sync_id", "last_consecutive_failures")

        reschedule(
            started_failed_not_permanently,
            msg_fn=lambda sm: f"Failed {sm['last_consecutive_failures']} times",
        )

    @classmethod
    def is_in_progress(cls, sync_id):
        """
        Return True if the task is still considered in-progress:
        1) It has a start timestamp,
        2) It has not finished or failed since that start, and
        3) It hasn’t exceeded MAX_RUN_LENGTH (to catch crashed/hung tasks).
        """
        now = timezone.now()
        manager = SyncManager.objects.get(name=cls.__name__, sync_id=sync_id)

        # 1) Must have started
        if manager.last_started_dt is None:
            return False

        # 2) Must not have finished or failed since that start
        if (
            manager.last_failed_dt is not None
            and manager.last_failed_dt > manager.last_started_dt
        ) or (
            manager.last_finished_dt is not None
            and manager.last_finished_dt > manager.last_started_dt
        ):
            return False

        # 3) Must be within the allowed run length window
        if now - manager.last_started_dt > cls.MAX_RUN_LENGTH:
            # Timed out: assume crash/hang and treat as not running
            return False

        return True

    @classmethod
    def is_scheduled(cls, sync_id):
        """
        Returns True if there is a scheduled-but-not-yet-started run, in either:

        1) A running task that was deferred (rescheduled), or
        2) An idle task that has a fresh schedule after its last completion.
        """

        manager = SyncManager.objects.get(name=cls.__name__, sync_id=sync_id)

        if cls.is_in_progress(sync_id):
            # During a run, last_rescheduled_dt is set when we defer for retry.
            # But it persists across runs, so only count it if it’s
            # newer than the current start (i.e. a fresh defer).
            return (
                manager.last_rescheduled_dt is not None
                and manager.last_rescheduled_dt > manager.last_started_dt
            )

        # Not running: use last_scheduled_dt, but only if it was set
        # after the most recent finish (or at all if never run).
        return (
            manager.last_scheduled_dt is not None
            and (
                manager.last_finished_dt is None
                or manager.last_scheduled_dt > manager.last_finished_dt
            )
            and (
                manager.last_failed_dt is None
                or manager.last_scheduled_dt > manager.last_failed_dt
            )
            or (
                manager.last_rescheduled_dt is not None
                and manager.last_consecutive_reschedules > 0
                and manager.permanently_failed is False
            )
        )


@contextmanager
def taskman_transition_lock(flaw_uuid):
    """
    serialize the direct taskman transitions of a single flaw

    in the synchronous taskman mode the transition is sent straight from
    the commit callback and two concurrent callbacks for the same flaw
    could otherwise interleave their state reads and sends so that the
    older workflow state is transitioned in Jira after the newer one -
    the asynchronous mode needs no ordering here as its transitions are
    sent by the per-flaw locked JiraTaskTransitionManager task instead

    the lock is a session-level Postgres advisory lock keyed by the flaw
    UUID: it takes no row locks so it cannot deadlock with the flaw or
    classification locking and it is released automatically once the
    connection closes even when a worker dies mid-transition
    """
    # read the very switch Flaw.tasksync uses so that the lock guards
    # exactly the paths that send the transition directly
    from osidb.models.flaw.flaw import JIRA_TASKMAN_ASYNCHRONOUS_SYNC

    if JIRA_TASKMAN_ASYNCHRONOUS_SYNC:
        yield
        return

    key = int.from_bytes(
        hashlib.sha256(str(flaw_uuid).encode()).digest()[:8], "big", signed=True
    )
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_lock(%s)", [key])
        try:
            yield
        finally:
            cursor.execute("SELECT pg_advisory_unlock(%s)", [key])


def reclassify_relinked_flaws(changed_affects):
    """
    re-run workflow classification for the flaws of the given affects

    relink_affects changes affect-tracker links by plain bulk updates which
    fire no save signals, so without an explicit reclassification the flaw
    workflow would never see the final link state and flaws could stall e.g.
    in PRE_SECONDARY_ASSESSMENT until some unrelated change re-saves them

    the classification is persisted by a narrow update to avoid a full flaw
    save (see OSIDB-5817) and the taskman task transition is scheduled only
    after the changes are committed so that no Jira network I/O happens
    under the classification row lock
    """
    from apps.taskman.constants import JIRA_TASKMAN_AUTO_SYNC_FLAW
    from osidb.models import Flaw

    flaw_uuids = {affect.flaw_id for affect in changed_affects}
    for flaw in Flaw.objects.filter(uuid__in=flaw_uuids):
        with transaction.atomic():
            # reload the flaw under the row lock that adjust_classification()
            # holds through the update below: a concurrent task assignment or
            # edit since the load above changes task_key (which guards the
            # classification) and the other classification inputs, so both
            # the baseline and the reclassification must come from the locked
            # row or a concurrent reclassification could be clobbered
            flaw = (
                Flaw._base_manager.select_for_update(no_key=True)
                .filter(pk=flaw.pk)
                .first()
            )
            if flaw is None:
                # the flaw is gone, nothing to reclassify
                continue
            old_classification = flaw.classification

            flaw.adjust_classification()
            if flaw.classification == old_classification:
                # no classification change - do not touch the flaw at all
                continue

            # auto_timestamps=False keeps updated_dt untouched so concurrent
            # flaw editors do not trip over the mid-air collision check;
            # local_updated_dt is still bumped so changed_after consumers
            # notice the workflow change, as the pre_save receiver would on
            # a full save
            Flaw.objects.filter(uuid=flaw.uuid).update(
                auto_timestamps=False,
                local_updated_dt=timezone.now(),
                workflow_name=flaw.workflow_name,
                workflow_state=flaw.workflow_state,
                classification_meta=flaw.classification_meta,
                resolved_dt=flaw.resolved_dt,
            )

        if not JIRA_TASKMAN_AUTO_SYNC_FLAW:
            continue

        def sync_taskman(flaw=flaw, old_classification=old_classification):
            try:
                # the state reload and the direct transition send must be
                # ordered per flaw: without the lock a concurrent callback
                # could send its older workflow state to Jira after this
                # newer one
                with taskman_transition_lock(flaw.uuid):
                    # reload so that a transition in the synchronous taskman
                    # mode cannot be computed from data made stale by a
                    # concurrent flaw change since our load
                    flaw.refresh_from_db()
                    flaw.tasksync(
                        jira_token=None,
                        jira_email=None,
                        diff={
                            "workflow_state": {
                                "old": old_classification["state"],
                                "new": flaw.workflow_state,
                            }
                        },
                    )
            except Exception:
                # the direct transition failed (e.g. a Jira outage in the
                # synchronous taskman mode) - schedule the retryable
                # transition manager job so the change is not lost: a
                # tracker sync retry would see no link change anymore and
                # therefore never re-schedule the transition itself
                logger.exception(f"taskman transition of flaw {flaw.uuid} failed")
                # schedule this flaw's retry before the opportunistic
                # reschedule sweep so that a sweep failure (e.g. while
                # re-enqueueing some other task) cannot prevent it
                JiraTaskTransitionManager.schedule(str(flaw.uuid))
                JiraTaskTransitionManager.check_for_reschedules()

        # run after the outermost transaction commits so the taskman task is
        # transitioned only when the new classification is really persisted;
        # robust keeps a taskman failure from failing the already committed
        # tracker sync - its retry would see no link change anymore
        transaction.on_commit(sync_taskman, robust=True)


class BZTrackerDownloadManager(SyncManager):
    """
    Sync manager class for Bugzilla => OSIDB Tracker synchronization.
    """

    class Meta:
        proxy = True

    def __str__(self):
        from osidb.models import Tracker

        result = super().__str__()

        trackers = Tracker.objects.filter(external_system_id=self.sync_id)
        tracker_ids = [t.external_system_id for t in trackers]
        result += f"Bugzilla trackers: {tracker_ids}\n"

        return result

    @staticmethod
    def link_tracker_with_affects(tracker_id, task="UNKNOWN"):
        # Code adapted from collectors.bzimport.convertors.BugzillaTrackerConvertor.affects

        from osidb.models import Affect, Flaw, Tracker

        tracker = Tracker.objects.get(external_system_id=tracker_id)

        affects = []
        failed_flaws = []
        failed_affects = []

        # Bugzilla flaws
        for bz_id in json.loads(tracker.meta_attr["blocks"]):
            flaws = Flaw.objects.filter(bz_id=bz_id)
            if not flaws:
                failed_flaws.append(bz_id)
            for flaw in flaws:
                try:
                    affect = flaw.affects.get(
                        ps_update_stream=tracker.ps_update_stream,
                        ps_component=tracker.meta_attr["ps_component"],
                    )
                except Affect.DoesNotExist:
                    failed_affects.append(
                        (
                            bz_id,
                            tracker.ps_update_stream,
                            tracker.meta_attr["ps_component"],
                        )
                    )
                else:
                    affects.append(affect)

        # Check whiteboard
        process_whiteboard = True
        try:
            whiteboard = json.loads(tracker.meta_attr["whiteboard"])
        except json.JSONDecodeError:
            process_whiteboard = False
        else:
            if not isinstance(whiteboard, dict) or "flaws" not in whiteboard:
                process_whiteboard = False

        # Non-Bugzilla flaws
        if process_whiteboard:
            for flaw_uuid in whiteboard["flaws"]:
                try:
                    flaw = Flaw.objects.get(uuid=flaw_uuid)
                except Flaw.DoesNotExist:
                    # no such flaw
                    continue

                try:
                    affect = flaw.affects.get(
                        ps_update_stream=tracker.ps_update_stream,
                        ps_component=tracker.meta_attr["ps_component"],
                    )
                except Affect.DoesNotExist:
                    # tracker created against
                    # non-existing affect
                    failed_affects.append(
                        (
                            flaw_uuid,
                            tracker.ps_update_stream,
                            tracker.meta_attr["ps_component"],
                        )
                    )
                    continue

                affects.append(affect)

        # Prevent eventual duplicates
        affects = list(set(affects))

        with (
            transaction.atomic(),
            pghistory_context(
                action="link_tracker_with_affects",
                celery_task_id=getattr(getattr(task, "request", None), "id", None),
            ),
        ):
            changed_affects = tracker.relink_affects(affects)
            tracker.save(raise_validation_error=False, auto_timestamps=False)
            reclassify_relinked_flaws(changed_affects)

        return affects, failed_flaws, failed_affects

    @staticmethod
    @app.task(name="sync_manager.bz_tracker_download", bind=True, queue="low")
    def sync_task(task, tracker_id, **kwargs):
        from collectors.bzimport import collectors

        BZTrackerDownloadManager.started(tracker_id, task)

        set_user_acls(settings.ALL_GROUPS)

        # Code adapted from collectors.bzimport.collectors.BugzillaTrackerCollector.collect
        collector = collectors.BugzillaTrackerCollector()
        permanent = False  # Default to non-permanent failure
        try:
            collector.sync_tracker(tracker_id)
            result = BZTrackerDownloadManager.link_tracker_with_affects(
                tracker_id, task
            )
            # Handle link failures
            affects, failed_flaws, failed_affects = result
            if failed_flaws:
                raise RuntimeError(
                    f"Flaws do not exist: {failed_flaws}, "
                    f"Affects do not exist: {failed_affects}"
                )
            elif failed_affects:
                permanent = True
                raise RuntimeError(f"Affects do not exist: {failed_affects}")
            elif not affects:
                raise RuntimeError("No Affects found")
        except Exception as e:
            BZTrackerDownloadManager.failed(tracker_id, e, permanent=permanent)
        else:
            BZTrackerDownloadManager.finished(tracker_id)
        finally:
            collector.free_queriers()


class BZSyncManager(SyncManager):
    """
    Sync manager class for OSIDB => Bugzilla synchronization.
    """

    class Meta:
        proxy = True

    def __str__(self):
        from osidb.models import Flaw

        result = super().__str__()
        flaws = Flaw.objects.filter(uuid=self.sync_id)
        cves = [f.cve_id or f.uuid for f in flaws]
        result += f"Flaws: {cves}\n"

        return result

    @classmethod
    def schedule(cls, sync_id, *args, **kwargs):
        """
        Schedule BZSyncManager's sync_task to Celery queue.

        This implementation uses custom de-duplication logic
        and a 20 seconds delay to mitigate "outdated model" conflicts on bugzilla.
        See OSIDB-3205 for more details.

        :param sync_id: Unique ID for synchronized data object.
        """

        # NOT calling super().schedule() on purpose. If the SyncManager
        # implementation changes, this becomes further technical debt.

        manager, _ = SyncManager.objects.get_or_create(
            name=cls.__name__, sync_id=sync_id
        )

        now = timezone.now()

        skip = False

        # Check if task should really run. If it is schedule multiple times
        # within FAIL_RESCHEDULE_DELAY, assume duplicates are attempted to
        # be scheduled. (If after more than FAIL_RESCHEDULE_DELAY,
        # allow reschedules.)
        # ScheduleManager.started is prone to race condition if started in
        # multiple celery workers concurrently, hence this check.
        if (
            manager.last_started_dt is not None
            and manager.last_scheduled_dt is not None
            and manager.last_started_dt < manager.last_scheduled_dt
            and now - manager.last_scheduled_dt < cls.FAIL_RESCHEDULE_DELAY
        ) or (
            manager.last_started_dt is None
            and manager.last_scheduled_dt is not None
            and now - manager.last_scheduled_dt < cls.FAIL_RESCHEDULE_DELAY
        ):
            skip = True

        if skip:
            logger.info(f"{cls.__name__} {sync_id}: Duplicate schedule skipped")
        else:
            SyncManager.objects.filter(name=cls.__name__, sync_id=sync_id).update(
                last_scheduled_dt=now
            )

            def schedule_task():
                try:
                    # countdown=20 so that if a client's action consists of a burst of
                    # multiple requests, the executed task probably doesn't start in the middle.
                    cls.sync_task.apply_async(
                        args=[sync_id, *args], kwargs=kwargs, countdown=20
                    )
                except AttributeError:
                    raise NotImplementedError(
                        "Sync task not implemented or not implemented as Celery task."
                    )
                logger.info(f"{cls.__name__} {sync_id}: Sync scheduled")

            # Avoid race condition by ensuring the task is scheduled after the
            # transaction so that the manager instance actually exists
            transaction.on_commit(schedule_task)

    @staticmethod
    @app.task(name="sync_manager.bzsync", bind=True, queue="low")
    def sync_task(task, flaw_id, **kwargs):
        # flaw_id is the flaw UUID
        from osidb.models import Flaw

        BZSyncManager.started(flaw_id, task)

        set_user_acls(settings.ALL_GROUPS)

        try:
            with pghistory_context(
                action="bzsync",
                celery_task_id=getattr(getattr(task, "request", None), "id", None),
            ):
                flaw = Flaw.objects.get(uuid=flaw_id)
                flaw._perform_bzsync()
        except Exception as e:
            BZSyncManager.failed(flaw_id, e)
        else:
            BZSyncManager.finished(flaw_id)


class JiraTaskSyncManager(SyncManager):
    """
    Sync manager class for OSIDB => Jira Task synchronization.
    """

    class Meta:
        proxy = True

    # Multiple flaw saves in quick succession (e.g. creation immediately
    # followed by field autofill) each call schedule() for the same flaw.
    # The task always re-fetches the flaw's current state and uses the
    # service account token, so a schedule while one is already running
    # carries no extra payload - collapse it into a single reschedule
    # instead of queuing a redundant duplicate (mirrors
    # JiraTaskTransitionManager).
    MODE = SyncManager.SyncManagerMode.EXCLUSIVE

    def __str__(self):
        from osidb.models import Flaw

        result = super().__str__()
        flaws = Flaw.objects.filter(uuid=self.sync_id)
        cves = [f.cve_id or f.uuid for f in flaws]
        result += f"Flaws: {cves}\n"

        return result

    @staticmethod
    @app.task(
        base=LockableTaskWithArgs,
        name="sync_manager.jira_task_sync",
        bind=True,
        queue="high",
        # Must last at least MAX_RUN_LENGTH - the same threshold
        # is_in_progress()/check_for_reschedules() use to decide a run is
        # stuck - or the Redis lock could expire while a still-legitimate
        # run is in flight, letting a concurrent duplicate through.
        #
        # Contention is dropped, not retried: LockableTaskWithArgs rejects
        # outright (Reject, no requeue) rather than retrying, since a
        # bounded Celery-retry-on-lock-contention policy would re-enqueue
        # tasks faster than workers could drain them (OSIDB-5189 revert).
        # Recovery for a dropped run is left to check_for_reschedules()'s
        # periodic sweep, on the MAX_RUN_LENGTH timescale (see the
        # scheduled_not_started bucket there), not the longer
        # MAX_SCHEDULE_DELAY.
        lock_ttl=int(SyncManager.MAX_RUN_LENGTH.total_seconds()),
    )
    def sync_task(task, flaw_id, **kwargs):
        """
        perform the sync of the task of the given flaw to Jira

        the task may not be existing yet when performing the first
        sync therefore we use the flaw UUID as the identifier
        """
        from osidb.models import Flaw

        JiraTaskSyncManager.started(flaw_id, task)

        set_user_acls(settings.ALL_GROUPS)

        try:
            with pghistory_context(
                action="jira_task_sync",
                celery_task_id=getattr(getattr(task, "request", None), "id", None),
            ):
                flaw = Flaw.objects.get(uuid=flaw_id)
                flaw._create_or_update_task()

        except Exception as e:
            JiraTaskSyncManager.failed(flaw_id, e)
        else:
            JiraTaskSyncManager.finished(flaw_id)


class JiraTaskTransitionManager(SyncManager):
    """
    Transition manager class for OSIDB => Jira Task state synchronization.
    """

    class Meta:
        proxy = True

    MODE = SyncManager.SyncManagerMode.EXCLUSIVE

    def __str__(self):
        from osidb.models import Flaw

        result = super().__str__()
        flaws = Flaw.objects.filter(uuid=self.sync_id)
        cves = [f.cve_id or f.uuid for f in flaws]
        result += f"Flaws: {cves}\n"

        return result

    @staticmethod
    @app.task(
        base=LockableTaskWithArgs,
        name="sync_manager.jira_task_transition",
        bind=True,
        queue="high",
        lock_ttl=60,
    )
    def sync_task(task, flaw_id, **kwargs):
        """
        perform the sync of the task state of the given flaw to Jira

        the task must exist or otherwise the operation fails
        the flaw UUID is ensured so it is used as the identifier
        """
        from osidb.models import Flaw

        JiraTaskTransitionManager.started(flaw_id, task)

        set_user_acls(settings.ALL_GROUPS)

        try:
            with pghistory_context(
                action="jira_task_transition",
                celery_task_id=getattr(getattr(task, "request", None), "id", None),
            ):
                flaw = Flaw.objects.get(uuid=flaw_id)
                flaw._transition_task()

        except Exception as e:
            JiraTaskTransitionManager.failed(flaw_id, e)
        else:
            JiraTaskTransitionManager.finished(flaw_id)


class JiraTrackerDownloadManager(SyncManager):
    """
    Sync manager class for Jira => OSIDB Tracker synchronization.
    """

    class Meta:
        proxy = True

    def __str__(self):
        from osidb.models import Tracker

        result = super().__str__()

        trackers = Tracker.objects.filter(external_system_id=self.sync_id)
        tracker_ids = [t.external_system_id for t in trackers]
        result += f"Jira trackers: {tracker_ids}\n"

        return result

    @staticmethod
    def link_tracker_with_affects(tracker_id, task="UNKNOWN"):
        # Code adapted from collectors.jiraffe.convertors.JiraTrackerConvertor.affects

        from collectors.jiraffe.constants import JIRA_BZ_ID_LABEL_RE
        from osidb.models import Affect, Flaw, Tracker
        from osidb.validators import CVE_RE_STR

        tracker = Tracker.objects.get(external_system_id=tracker_id)

        failed_flaws = []
        failed_affects = []

        flaws = set()

        # linking from the tracker side
        for label in json.loads(tracker.meta_attr["labels"]):
            if CVE_RE_STR.match(label):
                try:
                    flaws.add(Flaw.objects.get(cve_id=label))
                except Flaw.DoesNotExist:
                    failed_flaws.append(label)
                    continue

            if label.startswith("flawuuid:"):
                flaw_uuid = label.split(":")[1]
                try:
                    flaws.add(Flaw.objects.get(uuid=flaw_uuid))
                except Flaw.DoesNotExist:
                    failed_flaws.append(flaw_uuid)
                    continue

            if match := JIRA_BZ_ID_LABEL_RE.match(label):
                if not (linked_flaws := Flaw.objects.filter(bz_id=match.group(1))):
                    # tracker created against
                    # non-existing BZ ID
                    failed_flaws.append(match.group(1))
                    continue

                flaws.update(linked_flaws)

        affects = []
        for flaw in flaws:
            try:
                affect = flaw.affects.get(
                    ps_update_stream=tracker.ps_update_stream,
                    ps_component=tracker.meta_attr["ps_component"],
                )
            except Affect.DoesNotExist:
                # tracker created against
                # non-existing affect
                failed_affects.append(
                    (
                        flaw.bz_id,
                        tracker.ps_update_stream,
                        tracker.meta_attr["ps_component"],
                    )
                )
                continue

            affects.append(affect)

        with (
            transaction.atomic(),
            pghistory_context(
                action="link_tracker_with_affects",
                celery_task_id=getattr(getattr(task, "request", None), "id", None),
            ),
        ):
            changed_affects = tracker.relink_affects(affects)
            tracker.save(raise_validation_error=False, auto_timestamps=False)
            reclassify_relinked_flaws(changed_affects)

        return affects, failed_flaws, failed_affects

    @staticmethod
    @app.task(name="sync_manager.jira_tracker_download", bind=True, queue="high")
    def sync_task(task, tracker_id, **kwargs):
        from collectors.jiraffe.convertors import JiraTrackerConvertor
        from collectors.jiraffe.core import JiraQuerier

        JiraTrackerDownloadManager.started(tracker_id, task)

        set_user_acls(settings.ALL_GROUPS)

        permanent = False  # Default to non-permanent failure
        try:
            tracker_data = JiraQuerier().get_issue(tracker_id)
            tracker = JiraTrackerConvertor(tracker_data).tracker
            if tracker:
                with pghistory_context(
                    action="jira_tracker_download",
                    celery_task_id=getattr(getattr(task, "request", None), "id", None),
                ):
                    tracker.save()

            # Link this Jira tracker to OSIDB Affects as part of the sync process.
            result = JiraTrackerDownloadManager.link_tracker_with_affects(
                tracker_id, task
            )

            # Handle link failures
            affects, failed_flaws, failed_affects = result
            if failed_flaws:
                raise RuntimeError(
                    f"Flaws do not exist: {failed_flaws}, "
                    f"Affects do not exist: {failed_affects}"
                )
            elif failed_affects:
                permanent = True
                raise RuntimeError(f"Affects do not exist: {failed_affects}")
            elif not affects:
                raise RuntimeError("No Affects found")
        except Exception as e:
            JiraTrackerDownloadManager.failed(tracker_id, e, permanent=permanent)
        else:
            JiraTrackerDownloadManager.finished(tracker_id)
