"""
Workflows Framework

    this is the heart of this app implementing the logic over the workflow models
    the workflows themselves are defined separately in WORKFLOW_DIR defined in constants
"""

import logging
from os import listdir
from os.path import join

import yaml
from django.db import models, transaction
from django.utils import timezone

from osidb.acls import ACL
from osidb.helpers import deprecate_field

from .constants import WORKFLOW_DIR
from .exceptions import WorkflowDefinitionError
from .helpers import singleton
from .models import Workflow
from .tracking import add_classification_change, create_change_record

logger = logging.getLogger(__name__)


@singleton
class WorkflowFramework:
    """
    workflow operating framework

    loads and provides all available workflows
    and implements all workflow operating logic
    """

    _workflows = []

    @property
    def workflows(self):
        """
        workflows getter

        loads the workflows on the first run
        """
        if not self._workflows:
            self.load_workflows()

        return self._workflows

    def load_workflows(self):
        """workflows loader"""
        for file in listdir(WORKFLOW_DIR):
            if not file.endswith(".yml"):
                continue

            try:
                with open(
                    file=join(WORKFLOW_DIR, file), mode="r", encoding="utf8"
                ) as stream:
                    # create and register workflow instance
                    logger.info(f"Processing workflow definition: {file}")
                    self.register_workflow(Workflow(yaml.safe_load(stream)))

            except (KeyError, ValueError) as exception:
                raise WorkflowDefinitionError(
                    f"Invalid workflow definition {file}"
                ) from exception

    def register_workflow(self, workflow):
        """
        workflow registration

        keeps the workflows sorted according to the highest priority
        """
        self._workflows.append(workflow)
        self._workflows.sort(reverse=True)

    def classify(self, instance, state=True):
        """
        classify the instance in the proper workflow
        and optionally in the proper state too (by default)

        the proper workflow is the most prior accepting workflow

        the workflows are required to contain a default workflow with empty conditions
        so there is always at least one applicable workflow to classify an instance in

        returns:

            (workflow, state) classification by default
            or only workflow classification if requested by state param set to False
            None if instance has no task_key (flaws without Jira tasks are not classified)
        """
        # Only classify instances that have a Jira task
        if not instance.task_key:
            return None

        for workflow in self.workflows:
            if workflow.accepts(instance):
                return (workflow, workflow.classify(instance)) if state else workflow

    def get_effective_visibility(self, workflow_name, state_name):
        """
        Get the effective visibility for a state within a workflow.

        The effective visibility is the widest visibility defined across
        all states from the beginning up to and including the given state
        in the workflow's state sequence. This ensures that visibility
        gates are not skipped when a flaw is classified multiple states
        ahead, and that a later state cannot narrow visibility set by
        an earlier one.
        """
        for workflow in self.workflows:
            if workflow.name == workflow_name:
                effective = None
                for state in workflow.states:
                    if state.visibility:
                        acl = ACL.from_visibility(state.visibility)
                        if effective is None or acl > effective:
                            effective = acl
                    if state.name == state_name:
                        return effective

    def jira_status(self, instance):
        """
        Given an instance, return expected jira status and resolution
        """
        result = self.classify(instance)
        if result is None:
            return None, None
        _, state = result
        return state.jira_state, state.jira_resolution


class WorkflowModelManager(models.Manager):
    def get_queryset(self):
        return (
            super()
            .get_queryset()
            .annotate(
                workflow_classification=models.Func(
                    models.Value("workflow"),
                    models.F("workflow_name"),
                    models.Value("state"),
                    models.F("workflow_state"),
                    function="jsonb_build_object",
                    output_field=models.JSONField(),
                )
            )
            .all()
        )


class WorkflowModel(models.Model):
    """workflow model base class"""

    workflow_name = models.CharField(max_length=50, blank=True)
    workflow_state = models.CharField(max_length=50, blank=True)
    owner = models.CharField(max_length=60, blank=True)
    group_key = deprecate_field(models.CharField(max_length=60, blank=True))
    task_key = models.CharField(max_length=60, blank=True)
    task_updated_dt = models.DateTimeField(null=True, blank=True)
    # The datetime when the object entered the DONE workflow state, or null
    # otherwise. Maintained automatically by adjust_classification().
    resolved_dt = models.DateTimeField(null=True, blank=True)
    team_id = deprecate_field(models.CharField(max_length=8, blank=True))
    classification_meta = models.JSONField(default=list, blank=True)

    # the columns adjust_classification() sets on the instance
    CLASSIFICATION_FIELDS = frozenset(
        {
            "workflow_name",
            "workflow_state",
            "classification_meta",
            "resolved_dt",
        }
    )

    # set by adjust_classification() when it actually changed the columns above,
    # read by save() to decide whether a narrowed write dropped them
    _classification_adjusted = False

    class Meta:
        abstract = True
        indexes = [
            models.Index(fields=["workflow_name"]),
            models.Index(fields=["workflow_state"]),
            models.Index(fields=["owner"]),
        ]

    def save(self, *args, **kwargs):
        """
        Run super().save() in a transaction so the row lock adjust_classification()
        takes in the pre_save is held through the UPDATE, preventing a concurrent
        writer from clobbering the classification. Bugzilla/Jira sync runs in outer
        mixins after super().save(), so the lock is never held across network I/O.

        Also write back a classification a narrowed save would otherwise drop.
        Django freezes update_fields before pre_save runs and builds its UPDATE
        from that frozen list, so the classifier - which runs in pre_save, inside
        the super() call below - cannot add its own columns to it and they are
        silently left unwritten.

        Rather than predict in advance whether the classifier will run, let it
        run and record what it did: it sets _classification_adjusted only when it
        actually changed the columns, so the follow-up write below is driven by
        what happened and not by a guess. The write stays inside this
        transaction, so the row lock taken in the pre_save is still held and no
        concurrent writer can come between the two statements. It also lands
        before the mixins further up the MRO read the result - JiraTaskSyncMixin
        compares the old and new workflow_state after this returns.
        """
        self._classification_adjusted = False

        with transaction.atomic():
            super().save(*args, **kwargs)

            # an empty update_fields is a Django no-op and must stay one
            update_fields = kwargs.get("update_fields")
            if (
                update_fields
                and self._classification_adjusted
                and not self.CLASSIFICATION_FIELDS <= set(update_fields)
            ):
                type(self)._base_manager.filter(pk=self.pk).update(
                    **{
                        field: getattr(self, field)
                        for field in self.CLASSIFICATION_FIELDS
                    }
                )

    def refresh_from_db(self, *args, **kwargs):
        """
        reload the instance and drop the stored classification annotation

        workflow_classification is built by Postgres when the row is fetched
        (see WorkflowModelManager) and refresh_from_db() reloads only concrete
        fields, so the annotation would survive a refresh as a stale snapshot
        and the classification getter would keep returning it
        """
        super().refresh_from_db(*args, **kwargs)
        self.__dict__.pop("workflow_classification", None)

    def classify(self):
        """computed workflow classification"""
        result = WorkflowFramework().classify(self)
        if result is None:
            return {
                "workflow": "",
                "state": "",
            }
        workflow, state = result
        return {
            "workflow": workflow.name,
            "state": state.name,
        }

    @property
    def classification(self):
        """stored workflow classification"""
        return getattr(
            self,
            "workflow_classification",
            {
                "workflow": self.workflow_name,
                "state": self.workflow_state,
            },
        )

    @classification.setter
    def classification(self, classification):
        """
        setter for stored workflow classification

        may be given by either tuple or dictionary where its values
        may be either workflow objects or their names
        """
        if isinstance(classification, dict):
            workflow = classification["workflow"]
            state = classification["state"]
        else:
            workflow, state = classification

        self.workflow_name = workflow if isinstance(workflow, str) else workflow.name
        self.workflow_state = state if isinstance(state, str) else state.name
        self.workflow_classification = {
            "workflow": self.workflow_name,
            "state": self.workflow_state,
        }

    def _skip_reclassification(self):
        """
        hook allowing concrete models to veto re-classification
        the base workflow model never skips; concrete models may override this
        """
        return False

    def adjust_classification(self):
        """
        identify and set the right workflow:state for the instance, recording each
        change with human-readable reasoning

        This only updates the instance in memory; the caller persists it. The call
        must run inside an already-open transaction: this method locks the row to
        re-base and recompute, and that lock must stay held through the caller's
        write to avoid a concurrent writer clobbering the classification.

        Sets _classification_adjusted when it changes the classification columns,
        so save() can tell whether a narrowed write needs to carry them.
        """
        # Only classify if there is a task associated, otherwise workflow fields
        # should remain empty
        if not self.task_key:
            return

        # Concrete models may veto re-classification based on their own fields.
        if self._skip_reclassification():
            return

        # Import here to avoid circular import: signals.py imports WorkflowModel.
        from apps.workflows.signals import classification_changed

        # Store old classification before computing new one; re-base it on the
        # locked row so the recompute reflects any classification a concurrent
        # transaction committed before the caller initiated the transaction
        old_classification = self.classification
        if self.pk is not None:
            try:
                current = (
                    type(self)
                    ._base_manager.select_for_update(no_key=True)
                    .only(
                        "workflow_name",
                        "workflow_state",
                        "classification_meta",
                        "resolved_dt",
                    )
                    .get(pk=self.pk)
                )
            except type(self).DoesNotExist:
                current = None

            if current is not None:
                self.workflow_name = current.workflow_name
                self.workflow_state = current.workflow_state
                self.classification_meta = current.classification_meta
                self.resolved_dt = current.resolved_dt
                old_classification = {
                    "workflow": current.workflow_name,
                    "state": current.workflow_state,
                }

        # Compute new classification
        classification = self.classify()

        if classification == old_classification:
            # no change to be stored
            self.classification = old_classification
            return

        # Classification changed - track it
        add_classification_change(
            self,
            create_change_record(
                old_classification,
                classification,
                instance=self,
                framework=WorkflowFramework(),
            ),
        )

        # Update instance fields
        self.classification = classification

        # Stamp resolved_dt when entering DONE, clear it whenever not DONE
        was_done = old_classification["state"] == "DONE"
        is_done = classification["state"] == "DONE"
        if is_done and not was_done:
            self.resolved_dt = timezone.now()
        elif not is_done:
            self.resolved_dt = None

        # all four classification columns are now set on the instance - tell
        # save() so a narrowed write does not leave them behind
        self._classification_adjusted = True

        self.adjust_acls()  # possibly adjust ACLs too

        # Notify listeners that classification changed (e.g. ACE).
        classification_changed.send(
            sender=type(self),
            instance=self,
            old_classification=old_classification,
            new_classification=classification,
        )

    def jira_status(self):
        return WorkflowFramework().jira_status(self)

    def adjust_acls(self):
        if getattr(self, "_acls_already_propagated", False):
            return

        target = WorkflowFramework().get_effective_visibility(
            self.workflow_name, self.workflow_state
        )
        if not target:
            return

        # Serialize ACL widening on the root row before touching related rows.
        with transaction.atomic():
            current = None
            if self.pk is not None:
                try:
                    current = (
                        type(self)
                        ._base_manager.select_for_update(no_key=True)
                        .only("acl_read", "acl_write")
                        .get(pk=self.pk)
                    )
                except type(self).DoesNotExist:
                    pass

            if current is not None:
                self.acl_read = list(current.acl_read)
                self.acl_write = list(current.acl_write)
                if self.current_acl >= target:
                    return

            if self.current_acl < target:
                self.widen_acls(target)

            if current is not None:
                type(self)._base_manager.filter(pk=self.pk).update(
                    acl_read=self.acl_read,
                    acl_write=self.acl_write,
                )

            self.set_acls_nested()
