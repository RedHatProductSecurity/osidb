"""
workflow definitions validation tests
"""

import threading
import time
from datetime import datetime

import pytest
from django.conf import settings
from django.db import connection, transaction
from django.utils.timezone import make_aware, now

from apps.workflows.workflow import WorkflowFramework
from osidb.core import set_user_acls
from osidb.models import Affect, Flaw, Impact, WorkflowLabel
from osidb.models.flaw import flaw as flaw_module
from osidb.tests.factories import AffectFactory, FlawFactory, TrackerFactory

pytestmark = pytest.mark.unit


class TestWorkflows:
    @pytest.fixture()
    def workflows(self):
        return WorkflowFramework().workflows

    def test_workflow_framework_uniqueness(self):
        """test that there always exists only one workflow framework"""
        workflow_framework1 = WorkflowFramework()
        workflow_framework2 = WorkflowFramework()
        assert workflow_framework1 is workflow_framework2

    def test_workflow_exists(self, workflows):
        """test that some workflow exists"""
        assert len(workflows)

    def test_workflow_name_unique(self, workflows):
        """test that every workflow has a unique name"""
        assert len(set(w.name for w in workflows)) == len(workflows)

    def test_workflow_priority_unique(self, workflows):
        """test that every workflow has a unique priority"""
        assert len(set(w.priority for w in workflows)) == len(workflows)

    def test_workflow_priority_non_negative(self, workflows):
        """test that every workflow has a non-negative priority"""
        assert all(isinstance(w.priority, int) for w in workflows)
        assert all(w.priority >= 0 for w in workflows)

    def test_workflow_priority_order(self, workflows):
        """test that the workflows are ordered by decreasing priority"""
        for i in range(len(workflows)):
            if i + 1 < len(workflows):
                assert workflows[i].priority > workflows[i + 1].priority

    def test_default_workflow_exists(self, workflows):
        """
        test that there exists a default workflow with empty conditions
        """
        assert any(not workflow.conditions for workflow in workflows)

    def test_non_empty_states(self, workflows):
        """test that every workflow has non-empty states"""
        assert all(w.states for w in workflows)

    def test_draft_state_exists(self, workflows):
        """test that the initial state of every workflow has empty requirements"""
        assert all(not w.states[0].requirements for w in workflows)

    def test_state_name_unique(self, workflows):
        """test that every state in a workflow has a unique name"""
        for workflow in workflows:
            assert len(set(s.name for s in workflow.states)) == len(workflow.states)


class TestDefaultWorkflow:
    """
    Test the DEFAULT workflow end-to-end, walking a flaw through all states
    and verifying that requirements gate each transition correctly.

    Child model operations (creating affects, linking trackers, creating labels)
    should automatically trigger flaw reclassification via signals — no explicit
    flaw.save() needed after them.
    """

    @pytest.mark.enable_signals
    def test_default_workflow_regression(self):
        """
        Verify that removing a previously-satisfied requirement causes
        the flaw to regress to the last valid state.
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            task_key="TASK-2",
            owner="analyst@redhat.com",
            cwe_id="CWE-79",
        )
        AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # clear CWE — should regress past TRIAGE back to NEW
        flaw.cwe_id = ""
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        # restore CWE — should advance back to PRE_SECONDARY_ASSESSMENT
        flaw.cwe_id = "CWE-79"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # clear source — should regress to NEW (source is a TRIAGE requirement)
        flaw.source = ""
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        # restore source — should advance back to PRE_SECONDARY_ASSESSMENT
        flaw.source = "INTERNET"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # clear components — should regress to NEW (components is a TRIAGE requirement)
        flaw.components = []
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        # restore components
        flaw.components = ["kernel"]
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

    @pytest.mark.enable_signals
    def test_notaffected_advances_past_analysis(self):
        """
        Verify that a NOTAFFECTED affect (which has no resolution)
        is treated as resolved and advances the flaw past ANALYSIS.

        NOTAFFECTED also doesn't require trackers so the flaw satisfies
        SECONDARY_ASSESSMENT and since DONE has no requirements lands there.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-100",
            owner="analyst@redhat.com",
            impact=Impact.MODERATE,
            cwe_id="CWE-79",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            resolution=Affect.AffectResolution.NOVALUE,
        )
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "ANALYSIS"

        affect.affectedness = Affect.AffectAffectedness.NOTAFFECTED
        affect.save(raise_validation_error=False)
        assert flaw.workflow_state == "DONE"

    @pytest.mark.enable_signals
    def test_regression_out_of_done(self):
        """
        Verify that withdrawing a requirement regresses a flaw out of DONE.

        Flaw with resolved affects and filed trackers lands in DONE. Unresolving
        an affect withdraws the "has affects resolved" requirement and the
        flaw regresses back to ANALYSIS.
        """
        # build a flaw all the way to DONE
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-3",
            owner="analyst@redhat.com",
            impact=Impact.MODERATE,
            cwe_id="CWE-79",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        tracker = TrackerFactory.build(
            embargoed=False,
            ps_update_stream=affect.ps_update_stream,
        )
        tracker.save()
        affect.tracker = tracker
        affect.save(raise_validation_error=False)
        assert flaw.workflow_state == "DONE"

        # unresolve the affect — should regress out of DONE
        affect.affectedness = Affect.AffectAffectedness.NEW
        affect.resolution = Affect.AffectResolution.NOVALUE
        affect.save(raise_validation_error=False)
        flaw.refresh_from_db()
        assert flaw.workflow_state == "ANALYSIS"

    @pytest.mark.enable_signals
    def test_resolved_dt_being_set_correctly(self):
        """
        resolved_dt is stamped when a flaw enters DONE and cleared when it leaves.
        """
        # build a flaw all the way to DONE
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-123",
            owner="analyst@redhat.com",
            impact=Impact.MODERATE,
            cwe_id="CWE-79",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        # not resolved before reaching DONE (no trackers yet)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"
        assert flaw.resolved_dt is None

        before = now()
        tracker = TrackerFactory.build(
            embargoed=False,
            ps_update_stream=affect.ps_update_stream,
        )
        tracker.save()
        affect.tracker = tracker
        affect.save(raise_validation_error=False)
        after = now()

        # filing the tracker satisfies the remaining requirements and, since
        # DONE has none of its own, entering DONE stamps resolved_dt
        assert flaw.workflow_state == "DONE"
        assert flaw.resolved_dt is not None
        assert before <= flaw.resolved_dt <= after

        flaw.refresh_from_db()
        assert flaw.resolved_dt is not None  # persisted

        # leaving DONE clears it
        affect.affectedness = Affect.AffectAffectedness.NEW
        affect.resolution = Affect.AffectResolution.NOVALUE
        affect.save(raise_validation_error=False)
        flaw.refresh_from_db()
        assert flaw.workflow_state != "DONE"
        assert flaw.resolved_dt is None

    @pytest.mark.enable_signals
    def test_cwe_requirement_for_triage(self):
        """
        Verify that CWE is required to reach TRIAGE state.
        A flaw with all other TRIAGE requirements but missing CWE stays in NEW.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-CWE",
            source="INTERNET",
            impact=Impact.LOW,
            components=["kernel"],
            cwe_id="",
        )
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        flaw.cwe_id = "CWE-79"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "TRIAGE"

        flaw.cwe_id = ""
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

    @pytest.mark.enable_signals
    def test_cve_description_or_low_impact(self):
        """
        Verify the OR condition: TRIAGE requires either LOW impact or a
        non-empty cve_description. A MODERATE-impact flaw without
        cve_description stays in NEW; adding the description or switching
        to LOW impact advances it.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OR",
            owner="analyst@redhat.com",
            impact=Impact.MODERATE,
            cve_description="",
            cwe_id="CWE-79",
        )
        AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        # adding cve_description satisfies the OR condition → advances through TRIAGE
        flaw.cve_description = "A vulnerability in the kernel"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # removing cve_description regresses back to NEW
        flaw.cve_description = ""
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        # switching to LOW impact also satisfies the OR condition
        flaw.impact = Impact.LOW
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"


class TestManualWorkflow:
    """
    Test the MANUAL workflow conditions — flaws with manual-triage or
    potential-rejection labels should be classified under MANUAL.
    """

    @pytest.mark.enable_signals
    def test_manual_triage_label_triggers_manual_workflow(self):
        """
        A flaw with a manual-triage label should be classified under the
        MANUAL workflow instead of DEFAULT.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-MANUAL-1",
            impact=Impact.MODERATE,
        )
        assert flaw.workflow_name == "DEFAULT"

        WorkflowLabel.objects.create(flaw=flaw, name="manual-triage")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"

    @pytest.mark.enable_signals
    def test_potential_rejection_label_triggers_manual_workflow(self):
        """
        A flaw with a potential-rejection label (set by ACE) should be
        classified under the MANUAL workflow for human review.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-MANUAL-2",
            impact=Impact.MODERATE,
        )
        assert flaw.workflow_name == "DEFAULT"

        WorkflowLabel.objects.create(flaw=flaw, name="potential-rejection")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"

    @pytest.mark.enable_signals
    def test_removing_label_reverts_to_default_workflow(self):
        """
        Removing the potential-rejection label should reclassify the flaw
        back to the DEFAULT workflow.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-MANUAL-3",
            impact=Impact.MODERATE,
        )
        label = WorkflowLabel.objects.create(flaw=flaw, name="potential-rejection")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"

        label.delete()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "DEFAULT"

    @pytest.mark.enable_signals
    def test_either_label_satisfies_manual_condition(self):
        """
        The MANUAL workflow condition is an OR — either manual-triage or
        potential-rejection is sufficient. Having both should also work.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-MANUAL-4",
            impact=Impact.MODERATE,
        )
        label1 = WorkflowLabel.objects.create(flaw=flaw, name="manual-triage")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"

        WorkflowLabel.objects.create(flaw=flaw, name="potential-rejection")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"

        # removing one label should keep it MANUAL (the other still satisfies)
        label1.delete()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"


class TestReviewWorkflow:
    @pytest.mark.enable_signals
    def test_review_needed_label_triggers_review_workflow(self):
        """
        A flaw with a review-needed label should be classified under the
        REVIEW workflow instead of MANUAL (as long as there's no critical
        impact).
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.MODERATE,
        )
        assert flaw.workflow_name == "DEFAULT"

        WorkflowLabel.objects.create(flaw=flaw, name="review-needed")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"

    @pytest.mark.enable_signals
    def test_upgrade_to_critical_does_not_trigger_review_workflow(self):
        """
        Upgrading an existing flaw to critical should not move it to REVIEW
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.MODERATE,
        )
        assert flaw.workflow_name == "DEFAULT"

        flaw.impact = Impact.CRITICAL
        flaw.save()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "DEFAULT"

    @pytest.mark.enable_signals
    def test_new_critical_flaw_gets_review_label_and_review_workflow(self):
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.CRITICAL,
        )
        assert WorkflowLabel.objects.filter(flaw=flaw, name="review-needed").exists()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"

    @pytest.mark.enable_signals
    def test_removing_label_reverts_to_default_workflow(self):
        """
        Removing the review-needed label should reclassify the flaw
        back to the DEFAULT workflow (as long as there's no critical
        impact).
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.MODERATE,
        )
        label = WorkflowLabel.objects.create(flaw=flaw, name="review-needed")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"

        label.delete()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "DEFAULT"

    @pytest.mark.enable_signals
    def test_downgraded_critical_flaw_stays_in_review(self):
        """
        A downgraded flaw stays in REVIEW until approved.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.CRITICAL,
        )
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"

        flaw.impact = Impact.MODERATE
        flaw.save()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"

    @pytest.mark.enable_signals
    def test_existing_critical_flaw_is_not_sent_to_review_on_update(self):
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.CRITICAL,
        )
        # simulate a flaw created before this change, with no label
        WorkflowLabel.objects.get(flaw=flaw, name="review-needed").delete()
        flaw.refresh_from_db()
        flaw.save()
        flaw.refresh_from_db()
        assert flaw.workflow_name == "DEFAULT"

    @pytest.mark.enable_signals
    def test_approved_label_reverts_to_default_workflow(self):
        """
        Removing the review-needed label should reclassify the flaw
        back to the DEFAULT workflow.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-1",
            impact=Impact.MODERATE,
        )
        WorkflowLabel.objects.create(flaw=flaw, name="review-needed")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"

        WorkflowLabel.objects.create(flaw=flaw, name="approved")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "DEFAULT"

    @pytest.mark.enable_signals
    def test_review_state_transitions(self):
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REVIEW-2",
            impact=Impact.MODERATE,
            components=[],
            cve_description="",
            reported_dt=None,
            source="",
        )
        assert flaw.workflow_name == "DEFAULT"
        assert flaw.workflow_state == "NEW"

        WorkflowLabel.objects.create(flaw=flaw, name="review-needed")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REVIEW"
        assert flaw.workflow_state == "NEW"

        flaw.components = ["Dummy component"]
        flaw.cve_description = "Dummy description here"
        flaw.cwe_id = "CWE-9999"
        flaw.reported_dt = flaw.created_dt
        flaw.source = "INTERNET"
        flaw.title = "Dummy title"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_name == "REVIEW"
        assert flaw.workflow_state == "TRIAGE"

        AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            resolution=Affect.AffectResolution.NOVALUE,
        )
        assert flaw.workflow_name == "REVIEW"
        assert flaw.workflow_state == "ANALYSIS"

        WorkflowLabel.objects.create(flaw=flaw, name="approved")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "DEFAULT"
        assert flaw.workflow_state == "ANALYSIS"


class TestWorkflowFullTraversal:
    """
    End-to-end traversals of each workflow, walking a flaw through every state
    and verifying that requirements gate each transition correctly.

    Child model operations (creating affects, linking trackers, creating labels)
    automatically trigger flaw reclassification via signals — no explicit
    flaw.save() needed after them.
    """

    @pytest.mark.enable_signals
    def test_default_workflow_full_traversal(self):
        """
        Walk a flaw through NEW → TRIAGE → ANALYSIS → PRE_SECONDARY_ASSESSMENT →
        SECONDARY_ASSESSMENT → DONE, verifying each requirement gates progression.

        As DONE has empty requirements, a flaw that satisfies SECONDARY_ASSESSMENT
        (has trackers) also satisfies DONE and lands directly in DONE.

        Note: title and comment_zero must be non-empty at creation time due to
        Django's model-level blank=False constraint. These fields are tested
        for regression in TestDefaultWorkflow.test_default_workflow_regression.
        """
        # Start with a minimal flaw — title/comment_zero required by Django,
        # all other fields left empty to test as gates
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-1",
            owner="",
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        assert flaw.workflow_name == "DEFAULT"
        assert flaw.workflow_state == "NEW"

        # --- NEW → TRIAGE: requires components, CWE, impact, reported_dt,
        #     source, title, and (impact is low OR has cve_description) ---

        # add requirements one by one, verify flaw stays in NEW until all present
        flaw.source = "INTERNET"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        flaw.components = ["kernel"]
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        flaw.cwe_id = "CWE-79"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        flaw.impact = Impact.MODERATE
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        flaw.reported_dt = flaw.created_dt
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"

        # title is already set by FlawFactory, still missing the OR condition
        # (impact is low OR has cve_description) — MODERATE impact needs cve_description
        flaw.cve_description = "A vulnerability in the kernel"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "TRIAGE"

        # --- TRIAGE → ANALYSIS: requires affects ---

        # creating an affect triggers reclassification via signal
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            resolution=Affect.AffectResolution.NOVALUE,
        )
        assert flaw.workflow_state == "ANALYSIS"

        # --- ANALYSIS → PRE_SECONDARY_ASSESSMENT: requires affects resolved ---

        affect.affectedness = Affect.AffectAffectedness.AFFECTED
        affect.resolution = Affect.AffectResolution.DELEGATED
        affect.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # --- PRE_SECONDARY_ASSESSMENT → SECONDARY_ASSESSMENT → DONE: filing
        #     trackers satisfies SECONDARY_ASSESSMENT and, since DONE has no
        #     further requirements, the flaw advances straight to DONE ---

        # file a tracker and link it to the affect — signal triggers reclassification
        tracker = TrackerFactory.build(
            embargoed=False,
            ps_update_stream=affect.ps_update_stream,
        )
        tracker.save()
        affect.tracker = tracker
        affect.save(raise_validation_error=False)
        assert flaw.workflow_state == "DONE"
        assert flaw.workflow_name == "DEFAULT"

    @pytest.mark.enable_signals
    def test_manual_workflow_full_traversal(self):
        """
        Walk a MANUAL flaw through NEW → TRIAGE → ANALYSIS →
        PRE_SECONDARY_ASSESSMENT → DONE, verifying the reorganized MANUAL
        workflow gates progression the same way as DEFAULT.

        Because DONE now has empty requirements, a flaw that satisfies
        SECONDARY_ASSESSMENT (has trackers) also satisfies DONE and lands
        directly in DONE — SECONDARY_ASSESSMENT is kinda useless now but
        there is not yet an agreement to remove it so it is preserved.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-MANUAL-TRAVERSAL",
            owner="",
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        # an empty flaw starts in the DEFAULT
        assert flaw.workflow_name == "DEFAULT"
        assert flaw.workflow_state == "NEW"

        # the manual-triage label forces the MANUAL workflow
        WorkflowLabel.objects.create(flaw=flaw, name="manual-triage")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"
        assert flaw.workflow_state == "NEW"

        # --- NEW → TRIAGE: data requirements ---
        flaw.source = "INTERNET"
        flaw.components = ["kernel"]
        flaw.cwe_id = "CWE-79"
        flaw.impact = Impact.MODERATE
        flaw.reported_dt = flaw.created_dt
        flaw.cve_description = "A vulnerability in the kernel"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_name == "MANUAL"
        assert flaw.workflow_state == "TRIAGE"

        # --- TRIAGE → ANALYSIS: requires affects ---
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            resolution=Affect.AffectResolution.NOVALUE,
        )
        assert flaw.workflow_state == "ANALYSIS"

        # --- ANALYSIS → PRE_SECONDARY_ASSESSMENT: requires affects resolved ---
        affect.affectedness = Affect.AffectAffectedness.AFFECTED
        affect.resolution = Affect.AffectResolution.DELEGATED
        affect.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # --- filing trackers satisfies SECONDARY_ASSESSMENT and, since DONE has
        #     no further requirements, the flaw advances straight to DONE ---
        tracker = TrackerFactory.build(
            embargoed=False,
            ps_update_stream=affect.ps_update_stream,
        )
        tracker.save()
        affect.tracker = tracker
        affect.save(raise_validation_error=False)
        assert flaw.workflow_name == "MANUAL"
        assert flaw.workflow_state == "DONE"

    @pytest.mark.enable_signals
    def test_embargoed_workflow_full_traversal(self):
        """
        Walk an EMBARGOED flaw through NEW → TRIAGE → ANALYSIS →
        PRE_SECONDARY_ASSESSMENT → SECONDARY_ASSESSMENT, mirroring DEFAULT.

        The EMBARGOED DONE requires the flaw to no longer be embargoed, which
        conflicts with the workflow condition, so an embargoed flaw can never
        reach DONE — it rests in SECONDARY_ASSESSMENT until it is unembargoed
        and falls off this workflow.
        """
        flaw = FlawFactory(
            embargoed=True,
            task_key="TASK-EMBARGOED-TRAVERSAL",
            owner="",
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        assert flaw.workflow_name == "EMBARGOED"
        assert flaw.workflow_state == "NEW"

        # --- NEW → TRIAGE: data requirements (no owner required) ---
        flaw.source = "INTERNET"
        flaw.components = ["kernel"]
        flaw.cwe_id = "CWE-79"
        flaw.impact = Impact.MODERATE
        flaw.reported_dt = flaw.created_dt
        flaw.cve_description = "A vulnerability in the kernel"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "TRIAGE"

        # --- TRIAGE → ANALYSIS: requires affects ---
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            resolution=Affect.AffectResolution.NOVALUE,
        )
        assert flaw.workflow_state == "ANALYSIS"

        # --- ANALYSIS → PRE_SECONDARY_ASSESSMENT: requires affects resolved ---
        affect.affectedness = Affect.AffectAffectedness.AFFECTED
        affect.resolution = Affect.AffectResolution.DELEGATED
        affect.save(raise_validation_error=False)
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # --- PRE_SECONDARY_ASSESSMENT → SECONDARY_ASSESSMENT: requires trackers.
        #     DONE requires the flaw to be unembargoed, which conflicts with the
        #     EMBARGOED condition, so the flaw rests in SECONDARY_ASSESSMENT ---
        tracker = TrackerFactory.build(
            embargoed=True,
            ps_update_stream=affect.ps_update_stream,
        )
        tracker.save()
        affect.tracker = tracker
        affect.save(raise_validation_error=False)
        assert flaw.workflow_name == "EMBARGOED"
        assert flaw.workflow_state == "SECONDARY_ASSESSMENT"

    @pytest.mark.enable_signals
    def test_rejected_workflow_full_traversal(self):
        """
        The REJECTED workflow has a single DONE state with no requirements.
        A flaw labelled rejected (or auto-rejected) is classified straight
        into REJECTED/DONE regardless of how much data it has.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-REJECTED-TRAVERSAL",
            impact=Impact.MODERATE,
        )
        assert flaw.workflow_name == "DEFAULT"

        # the rejected label forces the REJECTED workflow, whose only state is DONE
        WorkflowLabel.objects.create(flaw=flaw, name="rejected")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "REJECTED"
        assert flaw.workflow_state == "DONE"


class TestWorkflowVisibilityGate:
    """
    Visibility (ACL) widening at the workflow gate.

    Leadership moved the PUBLIC visibility gate earlier — from
    PRE_SECONDARY_ASSESSMENT to TRIAGE — so that non-embargoed flaws are
    published as soon as they carry basic triage data, instead of waiting for
    all affects to be resolved. These tests exercise the real workflow YAML to
    lock that behaviour in and, critically, guard against embargoed flaws ever
    being published early.
    """

    def _fill_triage_requirements(self, flaw):
        """Populate the fields required to advance a flaw from NEW to TRIAGE."""
        flaw.source = "INTERNET"
        flaw.components = ["kernel"]
        flaw.cwe_id = "CWE-79"
        flaw.impact = Impact.MODERATE
        flaw.reported_dt = flaw.created_dt
        flaw.cve_description = "A vulnerability in the kernel"

    @pytest.mark.enable_signals
    def test_default_internal_flaw_made_public_at_triage(
        self, internal_read_groups, internal_write_groups
    ):
        """
        A non-embargoed INTERNAL flaw in the DEFAULT workflow is made PUBLIC
        the moment it reaches TRIAGE — and stays INTERNAL while still in NEW.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-DEFAULT-VIS",
            acl_read=internal_read_groups,
            acl_write=internal_write_groups,
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        assert flaw.workflow_name == "DEFAULT"
        assert flaw.workflow_state == "NEW"
        assert flaw.is_internal
        assert not flaw.is_public

        # a partial set of requirements keeps the flaw in NEW — still internal,
        # i.e. the gate does not open before TRIAGE
        flaw.source = "INTERNET"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "NEW"
        assert flaw.is_internal

        # completing the TRIAGE requirements crosses the visibility gate
        self._fill_triage_requirements(flaw)
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "TRIAGE"
        assert flaw.is_public
        assert not flaw.is_internal

    @pytest.mark.enable_signals
    def test_manual_internal_flaw_made_public_at_triage(
        self, internal_read_groups, internal_write_groups
    ):
        """
        A non-embargoed INTERNAL flaw in the MANUAL workflow is likewise made
        PUBLIC at TRIAGE (the MANUAL gate was moved to mirror DEFAULT).
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-MANUAL-VIS",
            acl_read=internal_read_groups,
            acl_write=internal_write_groups,
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        # force the MANUAL workflow via the manual-triage label
        WorkflowLabel.objects.create(flaw=flaw, name="manual-triage")
        flaw.refresh_from_db()
        assert flaw.workflow_name == "MANUAL"
        assert flaw.workflow_state == "NEW"
        assert flaw.is_internal

        self._fill_triage_requirements(flaw)
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_name == "MANUAL"
        assert flaw.workflow_state == "TRIAGE"
        assert flaw.is_public

    @pytest.mark.enable_signals
    def test_embargoed_flaw_not_published_at_triage(self):
        """
        Safety guard: an EMBARGOED flaw reaching TRIAGE must NOT be published.
        The EMBARGOED workflow carries no visibility gate, so the flaw stays
        embargoed until it is explicitly unembargoed.
        """
        flaw = FlawFactory(
            embargoed=True,
            task_key="TASK-EMBARGOED-VIS",
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        assert flaw.workflow_name == "EMBARGOED"
        assert flaw.workflow_state == "NEW"
        assert flaw.is_embargoed

        self._fill_triage_requirements(flaw)
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_name == "EMBARGOED"
        assert flaw.workflow_state == "TRIAGE"
        # the embargo must hold — no early publication
        assert flaw.is_embargoed
        assert not flaw.is_public

    @pytest.mark.enable_signals
    def test_triage_visibility_propagates_to_affects(
        self, internal_read_groups, internal_write_groups
    ):
        """
        When a non-embargoed flaw crosses the TRIAGE gate, the widened PUBLIC
        visibility propagates to its nested affects as well.
        """
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-VIS-NESTED",
            acl_read=internal_read_groups,
            acl_write=internal_write_groups,
            source="",
            impact="",
            components=[],
            reported_dt=None,
            cwe_id="",
            cve_description="",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            resolution=Affect.AffectResolution.NOVALUE,
            acl_read=internal_read_groups,
            acl_write=internal_write_groups,
        )
        assert flaw.is_internal
        assert affect.is_internal

        # completing the data requirements crosses the gate; because the flaw
        # already has an affect it settles in ANALYSIS, which inherits the
        # PUBLIC visibility opened at TRIAGE
        self._fill_triage_requirements(flaw)
        flaw.save(raise_validation_error=False)
        affect.refresh_from_db()

        assert flaw.workflow_state == "ANALYSIS"
        assert flaw.is_public
        assert affect.is_public


class TestNoClassification:
    @pytest.mark.enable_signals
    def test_no_classification_without_task_key(self):
        """
        Verify that a flaw without task_key has empty workflow fields
        regardless of how much data it has.
        """
        flaw = FlawFactory(embargoed=False, task_key="")
        AffectFactory(flaw=flaw)
        flaw.owner = "analyst@redhat.com"
        flaw.save(raise_validation_error=False)

        assert flaw.workflow_name == ""
        assert flaw.workflow_state == ""


class TestReclassificationDateGuard:
    """
    Flaws created before the configured cutoff that are already DONE must not
    be automatically re-classified (which would reopen them).
    """

    CUTOFF = make_aware(datetime(2026, 8, 3))

    @pytest.mark.enable_signals
    def test_old_done_flaw_not_reclassified(self, monkeypatch):
        """a pre-cutoff DONE flaw keeps its DONE state on re-classification"""
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-DONE",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        # force DONE despite the flaw not qualifying for it
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}

        flaw.adjust_classification()

        assert flaw.workflow_state == "DONE"

    @pytest.mark.enable_signals
    def test_recent_done_flaw_reclassified(self, monkeypatch):
        """a post-cutoff DONE flaw is still re-classified normally"""
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-NEW-DONE",
            created_dt=make_aware(datetime(2026, 8, 10)),
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}
        # persist the forced state so adjust_classification()'s DB re-base sees it
        Flaw.objects.filter(pk=flaw.pk).update(
            workflow_name="DEFAULT", workflow_state="DONE"
        )

        flaw.adjust_classification()

        assert flaw.workflow_state != "DONE"

    @pytest.mark.enable_signals
    def test_no_restriction_when_cutoff_unset(self, monkeypatch):
        """with no cutoff configured even old DONE flaws are re-classified"""
        monkeypatch.setattr(flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", None)
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-UNSET",
            created_dt=make_aware(datetime(2020, 1, 1)),
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}
        # persist the forced state so adjust_classification()'s DB re-base sees it
        Flaw.objects.filter(pk=flaw.pk).update(
            workflow_name="DEFAULT", workflow_state="DONE"
        )

        flaw.adjust_classification()

        assert flaw.workflow_state != "DONE"

    @pytest.mark.enable_signals
    def test_old_non_done_flaw_reclassified(self, monkeypatch):
        """the guard only protects DONE flaws, not other pre-cutoff states"""
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-SA",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "SECONDARY_ASSESSMENT"}
        # persist the forced state so adjust_classification()'s DB re-base sees it
        Flaw.objects.filter(pk=flaw.pk).update(
            workflow_name="DEFAULT", workflow_state="SECONDARY_ASSESSMENT"
        )

        flaw.adjust_classification()

        assert flaw.workflow_state != "SECONDARY_ASSESSMENT"

    @pytest.mark.enable_signals
    def test_labeled_old_done_flaw_reclassified(self, monkeypatch):
        """
        a pre-cutoff DONE flaw opted in with the reclassification label is
        brought back under automatic classification
        """
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-DONE-OPTIN",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        WorkflowLabel.objects.create(
            flaw=flaw, name=flaw_module.WORKFLOW_RECLASSIFICATION_LABEL
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}
        # persist the forced state so adjust_classification()'s DB re-base sees it
        Flaw.objects.filter(pk=flaw.pk).update(
            workflow_name="DEFAULT", workflow_state="DONE"
        )

        flaw.adjust_classification()

        assert flaw.workflow_state != "DONE"

    @pytest.mark.enable_signals
    def test_removing_label_reexcludes_old_done_flaw(self, monkeypatch):
        """
        removing the reclassification label re-excludes a pre-cutoff DONE flaw
        from automatic classification
        """
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-DONE-OPTOUT",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        label = WorkflowLabel.objects.create(
            flaw=flaw, name=flaw_module.WORKFLOW_RECLASSIFICATION_LABEL
        )
        label.delete()
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}

        flaw.adjust_classification()

        assert flaw.workflow_state == "DONE"

    @pytest.mark.enable_signals
    def test_excluded_flaw_gets_alert_when_change_suppressed(self, monkeypatch):
        """
        an excluded pre-cutoff DONE flaw carries the alert only when the
        exclusion actually suppresses a classification change
        """
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-DONE-ALERT",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}
        # automatic classification would move it elsewhere, but it is suppressed
        monkeypatch.setattr(
            flaw, "classify", lambda: {"workflow": "DEFAULT", "state": "TRIAGE"}
        )
        flaw.save()

        assert flaw.valid_alerts.filter(name="flaw_reclassification_excluded").exists()

    @pytest.mark.enable_signals
    def test_excluded_flaw_no_alert_when_no_change(self, monkeypatch):
        """
        an excluded pre-cutoff DONE flaw whose computed classification matches
        the current one does not carry the alert - the exclusion changes nothing
        """
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-DONE-NODIFF",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}
        # automatic classification agrees with the current state
        monkeypatch.setattr(
            flaw, "classify", lambda: {"workflow": "DEFAULT", "state": "DONE"}
        )
        flaw.save()

        assert not flaw.valid_alerts.filter(
            name="flaw_reclassification_excluded"
        ).exists()

    @pytest.mark.enable_signals
    def test_labeled_flaw_has_no_exclusion_alert(self, monkeypatch):
        """an opted-in flaw does not carry the exclusion alert"""
        monkeypatch.setattr(
            flaw_module, "WORKFLOW_RECLASSIFICATION_START_DATE", self.CUTOFF
        )
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-OLD-DONE-NOALERT",
            created_dt=make_aware(datetime(2025, 1, 1)),
        )
        WorkflowLabel.objects.create(
            flaw=flaw, name=flaw_module.WORKFLOW_RECLASSIFICATION_LABEL
        )
        flaw.classification = {"workflow": "DEFAULT", "state": "DONE"}
        monkeypatch.setattr(
            flaw, "classify", lambda: {"workflow": "DEFAULT", "state": "TRIAGE"}
        )
        flaw.save()

        assert not flaw.valid_alerts.filter(
            name="flaw_reclassification_excluded"
        ).exists()


class TestWorkflowSaveTransactionBoundary:
    """
    WorkflowModel.save() wraps super().save() in a transaction so the row lock
    taken by adjust_classification() in the pre_save is held through the actual
    write. That transaction must NOT span the external Bugzilla/Jira sync, or
    the row lock would be held across network I/O (lock contention / slow
    responses). This relies on the sync mixins sitting ABOVE WorkflowModel in
    the MRO, so their post-super().save() sync runs after the transaction
    commits. Guard that ordering - a reorder would still pass the functional
    tests but silently hold locks across I/O in production.
    """

    def test_sync_mixins_precede_workflow_model_in_mro(self):
        from apps.bbsync.mixins import BugzillaSyncMixin
        from apps.taskman.mixins import JiraTaskSyncMixin
        from apps.workflows.workflow import WorkflowModel

        mro = Flaw.__mro__
        workflow_model_index = mro.index(WorkflowModel)
        for sync_mixin in (BugzillaSyncMixin, JiraTaskSyncMixin):
            assert mro.index(sync_mixin) < workflow_model_index, (
                f"{sync_mixin.__name__} must precede WorkflowModel in Flaw's MRO "
                "so its external I/O runs after WorkflowModel.save()'s transaction "
                "commits, keeping the classification row lock off the network call"
            )


class TestClassificationRace:
    """
    Regression test for the classification race condition where a concurrent
    save could move an auto-rejected flaw back out of REJECTED/DONE (a lost
    update on the workflow_name/workflow_state fields).

    adjust_classification() takes a row lock and re-bases/re-computes the
    classification under it, so the last committer always observes the other
    transaction's committed label and REJECTED/DONE wins.
    """

    @staticmethod
    def _flaw_row_lock_waiters():
        """number of backends (other than this one) blocked writing a flaw row"""
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE wait_event_type = 'Lock' AND pid <> pg_backend_pid() "
                "AND query ILIKE '%osidb_flaw%'"
            )
            return cursor.fetchone()[0]

    @pytest.mark.enable_signals
    @pytest.mark.django_db(transaction=True)
    def test_concurrent_auto_reject_is_not_clobbered(self):
        """
        While one transaction auto-rejects a flaw (creates the terminal label
        and reclassifies to REJECTED/DONE), a second concurrent save that is
        itself a legitimate forward transition (the "bot" fills in the last
        missing datum and would promote the flaw out of NEW) must not overwrite
        the rejection back to DEFAULT/<state>.

        This mirrors the production race: osidb-bot completes the data needed to
        move NEW -> TRIAGE/ANALYSIS at the same time ACE finds the component
        rejectable and applies the terminal label. Without serialization the bot
        computes its classification from a pre-auto-rejection snapshot (no label
        visible), promotes the flaw, and its row UPDATE - committing last -
        clobbers the REJECTED/DONE written by the auto-rejection.

        The bot save skips alert recreation (``no_alerts=True``) so it blocks
        only on the flaw row lock - otherwise both saves would contend on the
        same alert unique index first, serializing them and masking the
        workflow-field race under test.
        """
        set_user_acls(settings.ALL_GROUPS)

        # created without a CWE the flaw misses the last NEW -> TRIAGE
        # requirement and so sits in NEW until the bot supplies it below
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-CONCURRENT",
            owner="analyst@redhat.com",
            cwe_id="",
            impact=Impact.MODERATE,
        )
        AffectFactory(flaw=flaw)
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_name == "DEFAULT"
        assert flaw.workflow_state == "NEW"
        flaw_pk = flaw.pk

        # the "bot" holds a copy read before the auto-rejection
        bot_flaw = Flaw.objects.get(pk=flaw_pk)

        errors: dict[str, BaseException] = {}
        system_holds_lock = threading.Event()
        system_can_commit = threading.Event()

        def system_worker():
            """auto-reject the flaw and hold the row lock until released"""
            try:
                set_user_acls(settings.ALL_GROUPS)
                with transaction.atomic():
                    # creating the terminal label reclassifies the flaw to
                    # REJECTED/DONE via the post_save signal, taking (and
                    # holding) the flaw row lock until this transaction commits
                    WorkflowLabel.objects.create(
                        flaw=Flaw.objects.get(pk=flaw_pk), name="auto-rejected"
                    )
                    system_holds_lock.set()
                    system_can_commit.wait(timeout=10)
            except BaseException as exc:  # noqa: BLE001
                errors["system"] = exc
                system_holds_lock.set()
            finally:
                connection.close()

        def bot_worker():
            """
            supply the missing CWE on the stale copy concurrently - this is a
            real forward transition (NEW -> TRIAGE/ANALYSIS), not a no-op edit
            """
            try:
                set_user_acls(settings.ALL_GROUPS)
                bot_flaw.cwe_id = "CWE-79"
                bot_flaw.save(raise_validation_error=False, no_alerts=True)
            except BaseException as exc:  # noqa: BLE001
                errors["bot"] = exc
            finally:
                connection.close()

        system_thread = threading.Thread(target=system_worker)
        system_thread.start()
        assert system_holds_lock.wait(timeout=10)
        assert "system" not in errors

        bot_thread = threading.Thread(target=bot_worker)
        bot_thread.start()

        # wait until the bot is blocked trying to write the flaw row, so that
        # its classification was necessarily computed before the auto-rejection
        # committed, then let the auto-rejection commit
        deadline = time.time() + 10
        blocked = False
        while time.time() < deadline:
            if self._flaw_row_lock_waiters() >= 1:
                blocked = True
                break
            time.sleep(0.05)
        system_can_commit.set()

        system_thread.join(timeout=15)
        bot_thread.join(timeout=15)

        # prove the intended interleaving actually happened: the bot must have
        # blocked on the flaw row lock (otherwise the race was not exercised),
        # and both workers must have finished (a hung worker would leave errors
        # empty and report a misleading pass)
        assert blocked, "bot writer never blocked on the flaw row lock"
        assert not system_thread.is_alive()
        assert not bot_thread.is_alive()
        assert not errors, errors

        final = Flaw.objects.get(pk=flaw_pk)
        # the auto-rejected conclusion must stick despite the concurrent
        # promotion attempt
        assert final.workflow_name == "REJECTED"
        assert final.workflow_state == "DONE"
        # the concurrent edit is still applied (the save was not lost, only its
        # stale classification was corrected)
        assert final.cwe_id == "CWE-79"


class TestUpdateFieldsClassification:
    """
    Regression tests for the classification lost to update_fields.

    Django builds its UPDATE from update_fields alone, so a narrowed save
    silently drops everything the pre_save receivers set on the instance -
    the workflow classification and the fields update_flaw_fields maintains.
    Both are added back to the list before the write is built.
    """

    @pytest.mark.enable_signals
    def test_update_fields_persists_classification(self):
        """a narrowed save still writes the classification the pre_save computed"""
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-UPDATE-FIELDS",
            owner="analyst@redhat.com",
            cwe_id="",
        )
        flaw.save(raise_validation_error=False)
        flaw.refresh_from_db()
        assert flaw.workflow_state == "NEW"

        # the CWE completes the last outstanding TRIAGE requirement
        flaw.cwe_id = "CWE-79"
        flaw.save(raise_validation_error=False, update_fields=["cwe_id"])

        flaw.refresh_from_db()
        assert flaw.cwe_id == "CWE-79"
        assert flaw.workflow_state == "TRIAGE"

    @pytest.mark.enable_signals
    def test_update_fields_persists_local_updated_dt(self):
        """a narrowed save still writes the fields update_flaw_fields sets"""
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-LOCAL-UPDATED-DT",
        )
        flaw.save(raise_validation_error=False)
        flaw.refresh_from_db()
        before = flaw.local_updated_dt

        flaw.statement = "a new statement"
        flaw.save(raise_validation_error=False, update_fields=["statement"])

        flaw.refresh_from_db()
        assert flaw.statement == "a new statement"
        assert flaw.local_updated_dt > before

    @pytest.mark.enable_signals
    def test_update_fields_still_narrows_the_write(self):
        """
        the two extensions above must not quietly turn a narrowed save into a
        full-row one - a field left out of update_fields stays unwritten
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-NARROW",
        )
        flaw.save(raise_validation_error=False)
        flaw.refresh_from_db()
        stored_title = flaw.title

        flaw.statement = "a new statement"
        flaw.title = "a new title not meant to be written"
        flaw.save(raise_validation_error=False, update_fields=["statement"])

        flaw.refresh_from_db()
        assert flaw.statement == "a new statement"
        assert flaw.title == stored_title

    @pytest.mark.enable_signals
    def test_update_fields_keeps_derived_field_with_its_source(self):
        """
        major_incident_start_dt is derived from major_incident_state, so a
        narrowed save that does not carry the state must not write the date

        the receiver recomputes the date from the in-memory state on every
        save; persisting that without the state it was computed from would
        leave an approved major incident with no start date. the divergence is
        set up with a bulk update because it leaves updated_dt alone and so
        slips past the mid-air collision guard, which is what makes the stale
        in-memory state reachable at all.
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-DERIVED",
        )
        flaw.save(raise_validation_error=False)
        flaw.refresh_from_db()

        started = now()
        Flaw.objects.filter(pk=flaw.pk).update(
            auto_timestamps=False,
            major_incident_state=Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
            major_incident_start_dt=started,
        )
        # the in-memory instance still carries the pre-update state
        assert flaw.major_incident_state == Flaw.FlawMajorIncident.NOVALUE

        flaw.statement = "a new statement"
        flaw.save(raise_validation_error=False, update_fields=["statement"])

        flaw.refresh_from_db()
        assert flaw.statement == "a new statement"
        assert (
            flaw.major_incident_state == Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED
        )
        assert flaw.major_incident_start_dt == started

    @pytest.mark.enable_signals
    def test_update_fields_writes_derived_field_alongside_its_source(self):
        """
        the other half: when the source column is in the write the derived one
        joins it, so the pair stays consistent
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-DERIVED-PAIR",
        )
        flaw.save(raise_validation_error=False)
        flaw.refresh_from_db()
        assert flaw.major_incident_start_dt is None

        flaw.major_incident_state = Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED
        flaw.save(raise_validation_error=False, update_fields=["major_incident_state"])

        flaw.refresh_from_db()
        assert (
            flaw.major_incident_state == Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED
        )
        assert flaw.major_incident_start_dt is not None

    @pytest.mark.enable_signals
    def test_update_fields_untouched_without_a_task(self):
        """
        a flaw with no task is never classified so its workflow columns stay
        out of the narrowed write - the in-memory values were never re-based
        on the stored row and must not be allowed to overwrite it
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="",
        )
        flaw.save(raise_validation_error=False)

        # a stale classification on the in-memory instance, as a partially
        # built or outdated copy would carry
        flaw.workflow_name = "REJECTED"
        flaw.workflow_state = "DONE"
        flaw.statement = "a new statement"
        flaw.save(raise_validation_error=False, update_fields=["statement"])

        flaw.refresh_from_db()
        assert flaw.statement == "a new statement"
        assert flaw.workflow_name == ""
        assert flaw.workflow_state == ""

    def test_update_fields_untouched_when_classifier_does_not_run(self):
        """
        deliberately no enable_signals marker, so the pre_save classifier is
        disconnected and never runs

        save() must not write the workflow columns on its own initiative - only
        the classifier having actually changed them licenses the follow-up
        write, so a stale in-memory classification stays out of the database
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-NO-CLASSIFIER",
        )
        flaw.refresh_from_db()
        # the classifier never ran, so the columns were left empty
        assert flaw.workflow_name == ""
        assert flaw.workflow_state == ""

        # a stale classification on the in-memory instance
        flaw.workflow_name = "REJECTED"
        flaw.workflow_state = "DONE"
        flaw.statement = "a new statement"
        flaw.save(raise_validation_error=False, update_fields=["statement"])

        flaw.refresh_from_db()
        assert flaw.statement == "a new statement"
        assert flaw.workflow_name == ""
        assert flaw.workflow_state == ""


class TestClassificationAnnotationRefresh:
    """
    The stored classification is read from a Postgres annotation built when the
    row is fetched, and refresh_from_db() reloads concrete fields only - so the
    annotation has to be dropped on refresh or it survives as a stale snapshot.
    """

    @pytest.mark.enable_signals
    def test_refresh_from_db_drops_the_stale_annotation(self):
        flaw = FlawFactory(
            embargoed=False,
            impact=Impact.MODERATE,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            task_key="TASK-ANNOTATION",
            owner="analyst@redhat.com",
            cwe_id="",
        )
        flaw.save(raise_validation_error=False)

        # fetched through the manager, so it carries the annotation
        stale = Flaw.objects.get(pk=flaw.pk)
        assert stale.classification["state"] == "NEW"

        # advance the flaw behind the first instance's back
        flaw.cwe_id = "CWE-79"
        flaw.save(raise_validation_error=False)
        assert flaw.workflow_state == "TRIAGE"

        stale.refresh_from_db()
        assert stale.workflow_state == "TRIAGE"
        assert stale.classification["state"] == "TRIAGE"
