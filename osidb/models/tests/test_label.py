"""
Tests for the new polymorphic label models (FlawLabel hierarchy).

These tests verify the polymorphic model behavior, type routing,
and subclass-specific functionality.
"""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError
from freezegun import freeze_time

from osidb.models import PsUpdateStream, Tracker
from osidb.models.affect import Affect
from osidb.models.flaw.flaw import Flaw
from osidb.models.flaw.label import (
    AliasLabel,
    BULabel,
    CollaboratorLabel,
    CollaboratorLabelDefinition,
    FlawLabel,
    ProductFamilyLabel,
    ProductFamilyLabelDefinition,
    WorkflowLabel,
)
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def label_definitions():
    """
    Create common label definitions for tests that need pre-registered labels.

    This is required because CollaboratorLabel requires pre-registration.
    Tests that create label instances should use this fixture.
    Tests that test definition models themselves should NOT use this fixture.
    """
    # Collaborator label names used in label instance tests
    for name in [
        "collab-label",
        "test",
        "test-label",
        "context",
        "security-review",
        "label-NEW",
        "label-REQ",
        "label-SKIP",
        "label-DONE",
    ]:
        CollaboratorLabelDefinition.objects.get_or_create(name=name)

    # Product family label (minimal - tests create their own with specific filters)
    ProductFamilyLabelDefinition.objects.get_or_create(
        name="product", defaults={"ps_modules": []}
    )
    ProductFamilyLabelDefinition.objects.get_or_create(
        name="rh-openshift", defaults={"ps_modules": ["openshift-4"]}
    )


@pytest.mark.usefixtures("label_definitions")
class TestPolymorphicBasics:
    """Test basic polymorphic model behavior"""

    def test_create_different_subclasses(self):
        """Test creating instances of different label subclasses"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create one of each type
        collab = CollaboratorLabel.objects.create(
            flaw=flaw, name="collab-label", state=CollaboratorLabel.State.NEW
        )
        product = ProductFamilyLabel.objects.create(flaw=flaw, name="product-label")
        alias = AliasLabel.objects.create(flaw=flaw, name="alias-label")
        workflow = WorkflowLabel.objects.create(flaw=flaw, name="workflow-label")
        bu = BULabel.objects.create(flaw=flaw, name="bu-label", state=BULabel.State.NEW)

        # Verify they're all FlawLabel instances
        assert isinstance(collab, FlawLabel)
        assert isinstance(product, FlawLabel)
        assert isinstance(alias, FlawLabel)
        assert isinstance(workflow, FlawLabel)
        assert isinstance(bu, FlawLabel)

        # Verify they're also their specific types
        assert isinstance(collab, CollaboratorLabel)
        assert isinstance(product, ProductFamilyLabel)
        assert isinstance(alias, AliasLabel)
        assert isinstance(workflow, WorkflowLabel)
        assert isinstance(bu, BULabel)

    def test_polymorphic_query_returns_correct_subclass(self):
        """Test that querying FlawLabel returns the correct subclass instances"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create different types
        AliasLabel.objects.create(flaw=flaw, name="alias1")
        WorkflowLabel.objects.create(flaw=flaw, name="workflow1")

        # Query the base class
        labels = FlawLabel.objects.filter(flaw=flaw).order_by("name")

        # Should get back the specific subclasses, not base class
        assert isinstance(labels[0], AliasLabel)
        assert isinstance(labels[1], WorkflowLabel)

    def test_type_attribute(self):
        """Test that type attribute returns correct API type string"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        collab = CollaboratorLabel.objects.create(flaw=flaw, name="test")
        product = ProductFamilyLabel.objects.create(flaw=flaw, name="test2")
        alias = AliasLabel.objects.create(flaw=flaw, name="test3")
        workflow = WorkflowLabel.objects.create(flaw=flaw, name="test4")
        bu = BULabel.objects.create(flaw=flaw, name="test5")

        assert collab.type == "context_based"
        assert product.type == "product_family"
        assert alias.type == "alias"
        assert workflow.type == "workflow"
        assert bu.type == "bu"

    def test_unique_constraint_per_flaw(self):
        """Test that flaw + name must be unique"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        AliasLabel.objects.create(flaw=flaw, name="duplicate-test")

        # Same name on same flaw should fail (caught at validation level)
        with pytest.raises(ValidationError):
            AliasLabel.objects.create(flaw=flaw, name="duplicate-test")

    def test_same_name_different_flaw_allowed(self):
        """Test that same label name can exist on different flaws"""
        flaw1 = FlawFactory(embargoed=False)
        flaw2 = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw1)
        AffectFactory(flaw=flaw2)

        label1 = AliasLabel.objects.create(flaw=flaw1, name="same-name")
        label2 = AliasLabel.objects.create(flaw=flaw2, name="same-name")

        assert label1.name == label2.name
        assert label1.flaw != label2.flaw


@pytest.mark.usefixtures("label_definitions")
class TestCollaboratorLabel:
    """Tests for CollaboratorLabel (context-based) model"""

    def test_create_with_state(self):
        """Test creating collaborator label with state"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = CollaboratorLabel.objects.create(
            flaw=flaw,
            name="test-label",
            state=CollaboratorLabel.State.REQ,
            contributor="user@example.com",
        )

        assert label.state == CollaboratorLabel.State.REQ
        assert label.contributor == "user@example.com"
        assert label.relevant is True  # Default

    def test_state_choices(self):
        """Test all state choices are valid"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        states = [
            CollaboratorLabel.State.NEW,
            CollaboratorLabel.State.REQ,
            CollaboratorLabel.State.SKIP,
            CollaboratorLabel.State.DONE,
        ]

        for state in states:
            label = CollaboratorLabel.objects.create(
                flaw=flaw, name=f"label-{state}", state=state
            )
            assert label.state == state

    def test_relevant_field(self):
        """Test that relevant field can be set"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = CollaboratorLabel.objects.create(flaw=flaw, name="test", relevant=False)

        assert label.relevant is False

        label.relevant = True
        label.save()
        label.refresh_from_db()

        assert label.relevant is True


class TestProductFamilyLabel:
    """Tests for ProductFamilyLabel model"""

    def test_create_product_family_label(self):
        """Test creating product family label"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = ProductFamilyLabel.objects.create(flaw=flaw, name="rh-openshift")

        assert label.name == "rh-openshift"
        assert label.relevant is True  # Default

    def test_relevant_tracking(self):
        """Test that product family labels track relevance"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = ProductFamilyLabel.objects.create(
            flaw=flaw, name="product", relevant=True
        )

        assert label.relevant is True

        # Mark as irrelevant when affects change
        label.relevant = False
        label.save()
        label.refresh_from_db()

        assert label.relevant is False

    @pytest.mark.enable_signals
    def test_create_from_affect_respects_cross_type_uniqueness(self):
        """Test that create_from_affect checks all label types before creating"""
        # Create ps_module and ps_update_stream using factories
        ps_module = PsModuleFactory(name="test-module")
        ps_update_stream = PsUpdateStreamFactory(
            name="test-stream", ps_module=ps_module
        )

        # Create product family definition that will match our affect
        ProductFamilyLabelDefinition.objects.create(
            name="conflicting-name",
            ps_modules=[ps_module.name],
            ps_components=["test-component"],
        )

        flaw = FlawFactory(embargoed=False)

        # Create an alias label with the same name that the product family would use
        AliasLabel.objects.create(flaw=flaw, name="conflicting-name")

        # Create affect that would trigger ProductFamilyLabel creation
        # This should NOT raise IntegrityError because create_from_affect
        # now checks all label types, not just ProductFamilyLabel
        AffectFactory(
            flaw=flaw,
            ps_module=ps_module.name,
            ps_component="test-component",
            ps_update_stream=ps_update_stream.name,
        )

        # Verify no ProductFamilyLabel was created (because name already exists)
        assert not ProductFamilyLabel.objects.filter(
            flaw=flaw, name="conflicting-name"
        ).exists()

        # Verify the AliasLabel still exists
        assert AliasLabel.objects.filter(flaw=flaw, name="conflicting-name").exists()

    @pytest.mark.enable_signals
    def test_update_relevance_respects_cross_type_uniqueness(self):
        """Test that update_relevance checks all label types before creating"""
        # Create ps_module and ps_update_stream using factories
        ps_module = PsModuleFactory(name="test-module2")
        ps_update_stream = PsUpdateStreamFactory(
            name="test-stream2", ps_module=ps_module
        )

        # Create product family definition
        ProductFamilyLabelDefinition.objects.create(
            name="another-conflict",
            ps_modules=[ps_module.name],
            ps_components=["test-component2"],
        )

        flaw = FlawFactory(embargoed=False)

        # Create a WorkflowLabel with the conflicting name
        WorkflowLabel.objects.create(flaw=flaw, name="another-conflict")

        # Create affect that matches the ProductFamilyLabelDefinition
        AffectFactory(
            flaw=flaw,
            ps_module=ps_module.name,
            ps_component="test-component2",
            ps_update_stream=ps_update_stream.name,
        )

        # Call update_relevance directly
        # This should NOT raise IntegrityError
        ProductFamilyLabel.update_relevance(flaw)

        # Verify no ProductFamilyLabel was created
        assert not ProductFamilyLabel.objects.filter(
            flaw=flaw, name="another-conflict"
        ).exists()

        # Verify the WorkflowLabel still exists
        assert WorkflowLabel.objects.filter(flaw=flaw, name="another-conflict").exists()

    @pytest.mark.enable_signals
    def test_update_relevance_exclusion_per_affect(self):
        """
        An exclusion on one affect must not suppress a definition
        matched by a different affect.
        """
        ps_included = PsModuleFactory(name="included-module")
        ps_excluded = PsModuleFactory(name="excluded-module")
        PsUpdateStreamFactory(name="inc-stream", ps_module=ps_included)
        PsUpdateStreamFactory(name="exc-stream", ps_module=ps_excluded)

        ProductFamilyLabelDefinition.objects.create(
            name="per-affect-test",
            ps_modules=["included-module"],
            ps_modules_exclude=["excluded-module"],
        )

        flaw = FlawFactory(embargoed=False)
        AffectFactory(
            flaw=flaw,
            ps_module="included-module",
            ps_component="comp-a",
            ps_update_stream="inc-stream",
        )
        AffectFactory(
            flaw=flaw,
            ps_module="excluded-module",
            ps_component="comp-b",
            ps_update_stream="exc-stream",
        )

        # Force irrelevant so the assertion proves update_relevance
        # restores it based on the included affect, not signal state.
        ProductFamilyLabel.objects.filter(flaw=flaw, name="per-affect-test").update(
            relevant=False
        )

        ProductFamilyLabel.update_relevance(flaw)

        assert ProductFamilyLabel.objects.filter(
            flaw=flaw, name="per-affect-test", relevant=True
        ).exists()


class TestAliasLabel:
    """Tests for AliasLabel model"""

    def test_create_alias_label(self):
        """Test creating alias label with free-form text"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = AliasLabel.objects.create(flaw=flaw, name="incident-12345")

        assert label.name == "incident-12345"
        assert isinstance(label, AliasLabel)

    def test_alias_no_additional_fields(self):
        """Test that alias labels only have base fields"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = AliasLabel.objects.create(flaw=flaw, name="test-alias")

        # Should not have state or contributor fields
        assert not hasattr(label, "state")
        assert not hasattr(label, "contributor")

    def test_alias_special_characters(self):
        """Test that alias labels accept special characters"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        special_names = [
            "bug-tracker-ABC-123",
            "customer@case.com",
            "incident_2024_01",
            "CVE-2024-alias",
        ]

        for name in special_names:
            label = AliasLabel.objects.create(flaw=flaw, name=name)
            assert label.name == name


class TestWorkflowLabel:
    """Tests for WorkflowLabel model"""

    def test_create_workflow_label(self):
        """Test creating workflow label"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = WorkflowLabel.objects.create(flaw=flaw, name="approved")

        assert label.name == "approved"
        assert isinstance(label, WorkflowLabel)

    def test_workflow_no_state_field(self):
        """Test that workflow labels don't have state/contributor fields"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = WorkflowLabel.objects.create(flaw=flaw, name="rejected")

        # Should not have state or contributor
        assert not hasattr(label, "state")
        assert not hasattr(label, "contributor")

    def test_workflow_binary_flag(self):
        """Test that workflow label presence is the flag itself"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # No "approved" label
        assert not WorkflowLabel.objects.filter(flaw=flaw, name="approved").exists()

        # Create it - now it exists (flag is True)
        WorkflowLabel.objects.create(flaw=flaw, name="approved")
        assert WorkflowLabel.objects.filter(flaw=flaw, name="approved").exists()

        # Delete it - flag is False again
        WorkflowLabel.objects.filter(flaw=flaw, name="approved").delete()
        assert not WorkflowLabel.objects.filter(flaw=flaw, name="approved").exists()

    def test_workflow_label_with_reason(self):
        """Test creating workflow label with reason"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = WorkflowLabel.objects.create(
            flaw=flaw,
            name="potential-rejection",
            reason="The 'test-component' component is not in the strict package list, low confidence, results could contain false positives.",
        )

        assert (
            label.reason
            == "The 'test-component' component is not in the strict package list, low confidence, results could contain false positives."
        )
        retrieved = WorkflowLabel.objects.get(flaw=flaw, name="potential-rejection")
        assert retrieved.reason == label.reason

    def test_workflow_label_default_reason(self):
        """Test that workflow label defaults to empty string for reason"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = WorkflowLabel.objects.create(flaw=flaw, name="approved")

        assert label.reason == ""


@pytest.mark.usefixtures("label_definitions")
class TestBULabel:
    """Tests for BU (Business Unit) label model"""

    def test_create_bu_label(self):
        """Test creating BU label with state"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = BULabel.objects.create(
            flaw=flaw,
            name="bu-security",
            state=BULabel.State.NEW,
            contributor="team@example.com",
        )

        assert label.state == BULabel.State.NEW
        assert label.contributor == "team@example.com"
        assert label.relevant is True

    def test_bu_state_transitions(self):
        """Test BU label state can transition"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = BULabel.objects.create(flaw=flaw, name="test", state=BULabel.State.NEW)

        assert label.state == BULabel.State.NEW

        label.state = BULabel.State.DONE
        label.save()
        label.refresh_from_db()

        assert label.state == BULabel.State.DONE

    @pytest.mark.parametrize(
        "affects,expected",
        [
            (
                [
                    (Affect.AffectAffectedness.NEW, Affect.AffectResolution.NOVALUE),
                    (
                        Affect.AffectAffectedness.AFFECTED,
                        Affect.AffectResolution.WONTFIX,
                    ),
                ],
                BULabel.State.NEW,
            ),
            (
                [
                    (
                        Affect.AffectAffectedness.AFFECTED,
                        Affect.AffectResolution.DELEGATED,
                    ),
                ],
                BULabel.State.NEW,
            ),
            (
                [
                    (
                        Affect.AffectAffectedness.NOTAFFECTED,
                        Affect.AffectResolution.NOVALUE,
                    ),
                    (
                        Affect.AffectAffectedness.NOTAFFECTED,
                        Affect.AffectResolution.NOVALUE,
                    ),
                ],
                BULabel.State.SKIP,
            ),
            (
                [
                    (
                        Affect.AffectAffectedness.AFFECTED,
                        Affect.AffectResolution.WONTFIX,
                    ),
                    (
                        Affect.AffectAffectedness.NOTAFFECTED,
                        Affect.AffectResolution.NOVALUE,
                    ),
                ],
                BULabel.State.DONE,
            ),
            (
                [
                    (Affect.AffectAffectedness.NEW, Affect.AffectResolution.WONTFIX),
                    (
                        Affect.AffectAffectedness.NOTAFFECTED,
                        Affect.AffectResolution.NOVALUE,
                    ),
                ],
                BULabel.State.DONE,
            ),
        ],
        ids=[
            "unresolved_new",
            "delegated_without_tracker",
            "all_not_affected",
            "resolved_with_affected",
            "resolved_without_affected",
        ],
    )
    def test_compute_state(self, affects, expected):
        built = [
            AffectFactory.build(affectedness=affectedness, resolution=resolution)
            for affectedness, resolution in affects
        ]
        assert BULabel.compute_state(built) == expected

    @staticmethod
    def _make_stream(team):
        """PS update stream of a PS module whose product has the given team"""
        ps_module = PsModuleFactory(name=f"{team}-module", ps_product__team=team)
        return PsUpdateStreamFactory(name=f"{team}-stream", ps_module=ps_module)

    @staticmethod
    def _make_affect(
        flaw,
        stream,
        component="test-component",
        affectedness=Affect.AffectAffectedness.NEW,
        resolution=Affect.AffectResolution.NOVALUE,
    ):
        return AffectFactory(
            flaw=flaw,
            ps_module=stream.ps_module.name,
            ps_component=component,
            ps_update_stream=stream.name,
            affectedness=affectedness,
            resolution=resolution,
        )

    @staticmethod
    def _make_tracker(
        stream: PsUpdateStream, affects: list[Affect] | None = None
    ) -> Tracker:
        """Tracker of the stream, linked to the given affects"""
        attrs = {
            "embargoed": False,
            "ps_update_stream": stream.name,
            "type": Tracker.BTS2TYPE[stream.ps_module.bts_name],
        }
        if affects:
            return TrackerFactory(affects=affects, **attrs)
        # the factory validation rejects a tracker without affects
        tracker = TrackerFactory.build(**attrs)
        tracker.save(raise_validation_error=False, auto_timestamps=False)
        return tracker

    def test_sync_for_flaw_creates_label(self):
        """Test that a BU label is created for the team of an affect"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        assert label.state == BULabel.State.NEW
        assert label.contributor == ""
        assert list(label.acl_read) == list(flaw.acl_read)
        assert list(label.acl_write) == list(flaw.acl_write)

    def test_sync_for_flaw_is_idempotent(self):
        """Test that syncing twice does not duplicate the label"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        BULabel.sync_for_flaw(flaw)
        assert BULabel.objects.filter(flaw=flaw).count() == 1

    def test_sync_for_flaw_updates_state_and_keeps_owner(self):
        """Test that a state change keeps the contributor"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        label.contributor = "owner@example.com"
        label.save()
        Affect.objects.filter(pk=affect.pk).update(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.WONTFIX,
        )
        BULabel.sync_for_flaw(flaw)
        label.refresh_from_db()
        assert label.state == BULabel.State.DONE
        assert label.contributor == "owner@example.com"

    def test_sync_for_flaw_any_team(self):
        """Test that every PS product team gets a label, with no pre-registration"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream("team-x"))
        BULabel.sync_for_flaw(flaw)
        assert BULabel.objects.filter(flaw=flaw, name="team-x").exists()

    def test_sync_for_flaw_blank_team(self):
        """Test that an affect whose product has no team creates no label"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream(""))
        BULabel.sync_for_flaw(flaw)
        assert not BULabel.objects.filter(flaw=flaw).exists()

    def test_sync_for_flaw_deleting_last_affect(self):
        """Test that the label is deleted with the last affect of the team"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        assert BULabel.objects.filter(flaw=flaw, name="team-a").exists()
        affect.delete()
        BULabel.sync_for_flaw(flaw)
        assert not BULabel.objects.filter(flaw=flaw).exists()

    def test_sync_for_flaw_deleting_owned_label_syncs_task(self):
        """Test deleting a label that had an owner syncs the flaw task"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        BULabel.objects.filter(flaw=flaw).update(contributor="owner@example.com")
        with patch.object(Flaw, "tasksync_bu_label_owners") as mock_sync:
            affect.delete()
            BULabel.sync_for_flaw(flaw)
        assert not BULabel.objects.filter(flaw=flaw).exists()
        mock_sync.assert_called_once()

    def test_sync_for_flaw_deleting_ownerless_label_skips_task_sync(self):
        """Test deleting a label without an owner does not sync the task"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        with patch.object(Flaw, "tasksync_bu_label_owners") as mock_sync:
            affect.delete()
            BULabel.sync_for_flaw(flaw)
        assert not BULabel.objects.filter(flaw=flaw).exists()
        mock_sync.assert_not_called()

    def test_sync_for_flaw_deleting_one_of_two_affects(self):
        """Test that the label stays while the team still has an affect"""
        flaw = FlawFactory(embargoed=False)
        stream = self._make_stream("team-a")
        affect = self._make_affect(flaw, stream, component="comp-1")
        self._make_affect(flaw, stream, component="comp-2")
        BULabel.sync_for_flaw(flaw)
        affect.delete()
        BULabel.sync_for_flaw(flaw)
        assert BULabel.objects.filter(flaw=flaw, name="team-a").exists()

    def test_sync_for_flaw_two_teams(self):
        """Test that each team gets its own label state"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream("team-a"))
        self._make_affect(
            flaw,
            self._make_stream("team-b"),
            affectedness=Affect.AffectAffectedness.NOTAFFECTED,
            resolution=Affect.AffectResolution.NOVALUE,
        )
        BULabel.sync_for_flaw(flaw)
        assert BULabel.objects.get(flaw=flaw, name="team-a").state == BULabel.State.NEW
        assert BULabel.objects.get(flaw=flaw, name="team-b").state == BULabel.State.SKIP

    def test_sync_for_flaw_delegated_waits_for_tracker(self):
        """Test that AFFECTED:DELEGATED affects are DONE only once all have a tracker"""
        flaw = FlawFactory(embargoed=False)
        stream = self._make_stream("team-a")
        affect1, affect2 = (
            self._make_affect(
                flaw,
                stream,
                component=component,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                resolution=Affect.AffectResolution.DELEGATED,
            )
            for component in ("comp-1", "comp-2")
        )
        BULabel.sync_for_flaw(flaw)
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        assert label.state == BULabel.State.NEW

        # one tracker missing keeps the whole team NEW
        self._make_tracker(stream, affects=[affect1])
        BULabel.sync_for_flaw(flaw)
        label.refresh_from_db()
        assert label.state == BULabel.State.NEW

        self._make_tracker(stream, affects=[affect2])
        BULabel.sync_for_flaw(flaw)
        label.refresh_from_db()
        assert label.state == BULabel.State.DONE

    def test_sync_for_flaw_name_taken_by_other_label_type(self):
        """Test that a name used by another label type does not break the sync"""
        flaw = FlawFactory(embargoed=False)
        AliasLabel.objects.create(flaw=flaw, name="team-a")
        self._make_affect(flaw, self._make_stream("team-a"))
        BULabel.sync_for_flaw(flaw)
        assert not BULabel.objects.filter(flaw=flaw).exists()

    @pytest.mark.enable_signals
    def test_affect_creation_syncs_bu_label(self):
        """Test that creating an affect creates the BU label"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream("team-a"))
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        assert label.state == BULabel.State.NEW

    @pytest.mark.enable_signals
    def test_affect_update_syncs_bu_label(self):
        """Test that resolving the affect moves the BU label to DONE"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        affect.affectedness = Affect.AffectAffectedness.AFFECTED
        affect.resolution = Affect.AffectResolution.WONTFIX
        affect.save()
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        assert label.state == BULabel.State.DONE

    @pytest.mark.enable_signals
    def test_affect_tracker_link_syncs_bu_label(self):
        """Test that linking and unlinking a tracker moves the BU label"""
        flaw = FlawFactory(embargoed=False)
        stream = self._make_stream("team-a")
        affect = self._make_affect(
            flaw,
            stream,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        assert label.state == BULabel.State.NEW

        affect.tracker = self._make_tracker(stream)
        affect.save()
        label.refresh_from_db()
        assert label.state == BULabel.State.DONE

        affect.tracker = None
        affect.save()
        label.refresh_from_db()
        assert label.state == BULabel.State.NEW

    @pytest.mark.enable_signals
    def test_affect_deletion_syncs_bu_label(self):
        """Test that deleting the last affect removes the BU label"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        assert BULabel.objects.filter(flaw=flaw, name="team-a").exists()
        affect.delete()
        assert not BULabel.objects.filter(flaw=flaw).exists()

    @pytest.mark.enable_signals
    def test_flaw_deletion_with_bu_labels(self):
        """Test that deleting a flaw with BU labels raises no error"""
        flaw = FlawFactory(embargoed=False)
        self._make_affect(flaw, self._make_stream("team-a"))
        assert BULabel.objects.filter(flaw=flaw).exists()
        flaw.delete()
        assert not BULabel.objects.filter(flaw_id=flaw.uuid).exists()

    @pytest.mark.enable_signals
    def test_affect_stream_change_moves_label_to_new_team(self):
        """Test that changing the PS update stream changes the team's label"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        assert BULabel.objects.filter(flaw=flaw, name="team-a").exists()
        affect.ps_update_stream = self._make_stream("team-b").name
        affect.save()
        assert not BULabel.objects.filter(flaw=flaw, name="team-a").exists()
        assert BULabel.objects.filter(flaw=flaw, name="team-b").exists()

    @pytest.mark.enable_signals
    def test_bulk_create_affects_syncs_bu_label(
        self, auth_client, test_api_v2_uri, bugzilla_token, jira_token
    ):
        """BU label appears after the bulk affect creation"""
        team = "team-a"
        stream = self._make_stream(team)
        flaw = FlawFactory(embargoed=False)
        for i in range(2):
            AffectFactory(
                flaw=flaw,
                affectedness=Affect.AffectAffectedness.NEW,
                ps_module=stream.ps_module.name,
                ps_update_stream=stream.name,
                ps_component=f"component{i}",
            )
        nonbulk_response = auth_client().get(
            f"{test_api_v2_uri}/affects?flaw__cve_id={flaw.cve_id}"
        )
        assert nonbulk_response.status_code == 200
        bulk_request = []
        for aff in nonbulk_response.json()["results"]:
            tmp_aff = dict(aff)
            for field in ("uuid", "created_dt", "updated_dt", "resolved_dt", "alerts"):
                del tmp_aff[field]
            bulk_request.append(tmp_aff)
        # the delete signal drops the label with the last affect
        Affect.objects.all().delete()
        assert BULabel.objects.filter(flaw=flaw).count() == 0
        response = auth_client().post(
            f"{test_api_v2_uri}/affects/bulk",
            bulk_request,
            format="json",
            HTTP_BUGZILLA_API_KEY=bugzilla_token,
            HTTP_JIRA_API_KEY=jira_token,
        )
        assert response.status_code == 200
        labels = BULabel.objects.filter(flaw=flaw)
        assert labels.count() == 1
        assert labels.first().name == team
        assert labels.first().state == BULabel.State.NEW

    @pytest.mark.enable_signals
    def test_bulk_put_affects_syncs_bu_label(
        self, auth_client, test_api_v2_uri, bugzilla_token, jira_token
    ):
        """BU label moves to DONE after the affect is resolved via bulk PUT"""
        flaw = FlawFactory(embargoed=False)
        affect = self._make_affect(flaw, self._make_stream("team-a"))
        label = BULabel.objects.get(flaw=flaw, name="team-a")
        assert label.state == BULabel.State.NEW
        client = auth_client()
        payload = client.get(f"{test_api_v2_uri}/affects/{affect.uuid}").json()
        payload["affectedness"] = "AFFECTED"
        payload["resolution"] = "WONTFIX"
        response = client.put(
            f"{test_api_v2_uri}/affects/bulk",
            [payload],
            format="json",
            HTTP_BUGZILLA_API_KEY=bugzilla_token,
            HTTP_JIRA_API_KEY=jira_token,
        )
        assert response.status_code == 200, response.json()
        label.refresh_from_db()
        assert label.state == BULabel.State.DONE


class TestLabelDefinitions:
    """Tests for label definition registry models"""

    def test_create_collaborator_label_definition(self):
        """Test creating a context-based label definition"""
        definition = CollaboratorLabelDefinition.objects.create(
            name="test-context",
        )

        assert definition.name == "test-context"
        assert definition.uuid is not None

    def test_create_product_family_definition_with_filters(self):
        """Test creating product family definition with ps_module filters"""
        definition = ProductFamilyLabelDefinition.objects.create(
            name="rh-openshift",
            ps_modules=["openshift-4", "openshift-3"],
            ps_components=["openshift"],
            ps_modules_exclude=["openshift-old"],
        )

        assert definition.name == "rh-openshift"
        assert definition.ps_modules == ["openshift-4", "openshift-3"]
        assert definition.ps_components == ["openshift"]
        assert definition.ps_modules_exclude == ["openshift-old"]

    def test_unique_label_name_per_type(self):
        """Test that label names must be unique within each definition type"""
        CollaboratorLabelDefinition.objects.create(name="test-label")

        # Same name in different type is allowed
        ProductFamilyLabelDefinition.objects.create(name="test-label")

        # Duplicate in same type fails
        with pytest.raises(IntegrityError):
            CollaboratorLabelDefinition.objects.create(name="test-label")

    def test_alias_and_workflow_have_no_definitions(self):
        """Test that ALIAS and WORKFLOW labels don't have definition models"""
        # This test documents that there are no AliasLabelDefinition or
        # WorkflowLabelDefinition models - those types are free-form
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Can create alias and workflow labels without any definition
        AliasLabel.objects.create(flaw=flaw, name="any-name")
        WorkflowLabel.objects.create(flaw=flaw, name="any-workflow")


@pytest.mark.usefixtures("label_definitions")
class TestMixedLabelTypes:
    """Tests for multiple label types on one flaw"""

    def test_all_types_coexist(self):
        """Test that all label types can coexist on one flaw"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create one of each type
        CollaboratorLabel.objects.create(flaw=flaw, name="context")
        ProductFamilyLabel.objects.create(flaw=flaw, name="product")
        AliasLabel.objects.create(flaw=flaw, name="alias")
        WorkflowLabel.objects.create(flaw=flaw, name="workflow")
        BULabel.objects.create(flaw=flaw, name="bu")

        # All should exist
        labels = FlawLabel.objects.filter(flaw=flaw)
        assert labels.count() == 5

        # Verify we get the right subclasses
        types = {type(label) for label in labels}
        assert types == {
            CollaboratorLabel,
            ProductFamilyLabel,
            AliasLabel,
            WorkflowLabel,
            BULabel,
        }

    def test_query_by_specific_type(self):
        """Test querying for specific label types"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        AliasLabel.objects.create(flaw=flaw, name="alias1")
        AliasLabel.objects.create(flaw=flaw, name="alias2")
        WorkflowLabel.objects.create(flaw=flaw, name="workflow1")

        # Query just aliases
        aliases = AliasLabel.objects.filter(flaw=flaw)
        assert aliases.count() == 2
        assert all(isinstance(label, AliasLabel) for label in aliases)

        # Query just workflows
        workflows = WorkflowLabel.objects.filter(flaw=flaw)
        assert workflows.count() == 1
        assert isinstance(workflows[0], WorkflowLabel)


class TestLabelAndDefinitionIntegration:
    """Test integration between label instances and their definitions"""

    def test_collaborator_label_requires_definition(self):
        """Test that CollaboratorLabel requires pre-registration"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Attempt to create without definition - should fail
        with pytest.raises(ValidationError) as exc_info:
            CollaboratorLabel.objects.create(
                flaw=flaw,
                name="unregistered-label",
                state=CollaboratorLabel.State.NEW,
            )

        assert "must be pre-registered" in str(exc_info.value)

    def test_collaborator_label_with_definition(self):
        """Test that CollaboratorLabel works when definition exists"""
        # Create definition first
        CollaboratorLabelDefinition.objects.create(name="security-review")

        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create label instance - should succeed
        label = CollaboratorLabel.objects.create(
            flaw=flaw,
            name="security-review",
            state=CollaboratorLabel.State.NEW,
        )

        # Verify both exist and can be queried together
        assert label.name == "security-review"
        assert CollaboratorLabelDefinition.objects.filter(name=label.name).exists()

    def test_bu_label_needs_no_definition(self):
        """Test that BULabel no longer requires pre-registration"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # BU labels are sourced from PS product team values, not a registry
        label = BULabel.objects.create(
            flaw=flaw,
            name="platform-bu",
            state=BULabel.State.REQ,
        )

        assert label.name == "platform-bu"
        assert BULabel.objects.filter(flaw=flaw, name="platform-bu").exists()

    def test_product_family_label_with_filters(self):
        """Test ProductFamilyLabel with definition filters for auto-creation logic"""
        # Create definition with filters
        definition = ProductFamilyLabelDefinition.objects.create(
            name="rh-openshift",
            ps_modules=["openshift-4"],
            ps_components=["openshift", "kubernetes"],
        )

        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create label instance (would be auto-created by signal in real usage)
        label = ProductFamilyLabel.objects.create(
            flaw=flaw,
            name="rh-openshift",
        )

        # Verify definition filters can be queried for auto-creation logic
        assert label.name == "rh-openshift"

        # Simulate auto-creation filter matching
        matching_definitions = ProductFamilyLabelDefinition.objects.filter(
            name=definition.name,
            ps_modules__overlap=["openshift-4"],
        )
        assert matching_definitions.exists()
        assert matching_definitions.first().name == "rh-openshift"

    def test_alias_label_without_definition(self):
        """Test that AliasLabel works without any definition"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create alias label without any definition
        label = AliasLabel.objects.create(flaw=flaw, name="incident-12345")

        # Verify label exists but no definition needed
        assert label.name == "incident-12345"
        # No CollaboratorLabelDefinition or ProductFamilyLabelDefinition
        assert not CollaboratorLabelDefinition.objects.filter(
            name="incident-12345"
        ).exists()

    def test_workflow_label_without_definition(self):
        """Test that WorkflowLabel works without any definition"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create workflow label without any definition
        label = WorkflowLabel.objects.create(flaw=flaw, name="approved")

        # Verify label exists but no definition needed
        assert label.name == "approved"
        assert not CollaboratorLabelDefinition.objects.filter(name="approved").exists()

    def test_multiple_labels_share_same_definition(self):
        """Test that multiple label instances can reference the same definition"""
        # One definition
        CollaboratorLabelDefinition.objects.create(name="security-review")

        flaw1 = FlawFactory(embargoed=False)
        flaw2 = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw1)
        AffectFactory(flaw=flaw2)

        # Multiple instances using the same definition
        label1 = CollaboratorLabel.objects.create(flaw=flaw1, name="security-review")
        label2 = CollaboratorLabel.objects.create(flaw=flaw2, name="security-review")

        # Both labels reference the same definition
        assert label1.name == label2.name
        assert (
            CollaboratorLabelDefinition.objects.filter(name="security-review").count()
            == 1
        )

    def test_definition_can_exist_without_instances(self):
        """Test that definitions can be pre-registered without any instances"""
        # Create definitions without any label instances
        CollaboratorLabelDefinition.objects.create(name="unused-label")
        ProductFamilyLabelDefinition.objects.create(
            name="rh-rhel",
            ps_modules=["rhel-8"],
        )

        # Definitions exist
        assert CollaboratorLabelDefinition.objects.count() == 1
        assert ProductFamilyLabelDefinition.objects.count() == 1

        # But no label instances
        assert CollaboratorLabel.objects.count() == 0
        assert ProductFamilyLabel.objects.count() == 0

    def test_product_family_definition_filter_logic(self):
        """Test ProductFamilyLabelDefinition filter matching logic"""
        # Create definition with inclusion and exclusion filters
        ProductFamilyLabelDefinition.objects.create(
            name="rh-openshift",
            ps_modules=["openshift-4", "openshift-3", "openshift-2"],
            ps_components=["openshift"],
            ps_modules_exclude=["openshift-2"],
        )

        # Test filter matching (what auto-creation logic would use)
        # Should match: ps_module in inclusion list
        matches = ProductFamilyLabelDefinition.objects.filter(
            ps_modules__overlap=["openshift-4"]
        )
        assert matches.exists()

        # Should match: ps_component in inclusion list
        matches = ProductFamilyLabelDefinition.objects.filter(
            ps_components__overlap=["openshift"]
        )
        assert matches.exists()

        # Should be excluded: ps_module in both inclusion AND exclusion lists
        # (In real auto-creation logic, we'd check exclusion list after inclusion match)
        defs_with_openshift2 = ProductFamilyLabelDefinition.objects.filter(
            ps_modules__overlap=["openshift-2"]
        )
        assert defs_with_openshift2.exists()  # Matches inclusion filter

        # Now check if it's in the exclusion list
        should_be_excluded = defs_with_openshift2.filter(
            ps_modules_exclude__overlap=["openshift-2"]
        )
        assert (
            should_be_excluded.exists()
        )  # Yes, also in exclusion - don't create label!


class TestPgHistory:
    """Test that pghistory tracking works for labels"""

    def test_insert_event_tracked(self):
        """Test that label creation is tracked in audit table"""
        from django.apps import apps

        FlawLabelV2Audit = apps.get_model("osidb", "FlawLabelV2Audit")

        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create a workflow label (no definition needed)
        label = WorkflowLabel.objects.create(flaw=flaw, name="approved")

        # Check audit record was created
        audit_records = FlawLabelV2Audit.objects.filter(uuid=label.uuid)
        assert audit_records.exists()

        # Should have one INSERT event
        insert_events = audit_records.filter(pgh_label="insert")
        assert insert_events.count() == 1

        # Audit record should have the same data
        insert_event = insert_events.first()
        assert insert_event.name == "approved"
        assert insert_event.flaw_id == flaw.pk

    def test_audit_trail_captures_label_lifecycle(self):
        """Test that audit trail captures complete label lifecycle"""
        from django.apps import apps

        FlawLabelV2Audit = apps.get_model("osidb", "FlawLabelV2Audit")

        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create a workflow label
        label = WorkflowLabel.objects.create(flaw=flaw, name="approved")
        label_uuid = label.uuid

        # Verify creation was audited
        audit_records = FlawLabelV2Audit.objects.filter(uuid=label_uuid)
        assert audit_records.count() > 0, "Label creation should be audited"

        # Delete and verify deletion is audited
        label.delete()

        delete_audit = FlawLabelV2Audit.objects.filter(
            uuid=label_uuid, pgh_label="delete"
        )
        assert delete_audit.exists(), "Label deletion should be audited"

    def test_delete_event_tracked(self):
        """Test that label deletion is tracked in audit table"""
        from django.apps import apps

        FlawLabelV2Audit = apps.get_model("osidb", "FlawLabelV2Audit")

        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Create an alias label
        label = AliasLabel.objects.create(flaw=flaw, name="temp-label")
        label_uuid = label.uuid
        label_name = label.name

        # Delete it
        label.delete()

        # Check DELETE event was recorded
        audit_records = FlawLabelV2Audit.objects.filter(uuid=label_uuid)
        delete_events = audit_records.filter(pgh_label="delete")
        assert delete_events.count() == 1

        # Audit record preserves the deleted data
        delete_event = delete_events.first()
        assert delete_event.name == label_name

    def test_workflow_label_changes_tracked(self):
        """Test that workflow label changes are auditable (critical for classification)"""
        from django.apps import apps

        FlawLabelV2Audit = apps.get_model("osidb", "FlawLabelV2Audit")

        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        # Add workflow label
        approved = WorkflowLabel.objects.create(flaw=flaw, name="approved")
        approved_uuid = approved.uuid

        # Remove it (simulate classification change)
        approved.delete()

        # Add different workflow label
        rejected = WorkflowLabel.objects.create(flaw=flaw, name="rejected")

        # Audit trail should show both labels
        approved_audit = FlawLabelV2Audit.objects.filter(
            uuid=approved_uuid, name="approved"
        )
        assert approved_audit.exists()
        assert approved_audit.filter(pgh_label="insert").exists()
        assert approved_audit.filter(pgh_label="delete").exists()

        rejected_audit = FlawLabelV2Audit.objects.filter(
            uuid=rejected.uuid, name="rejected"
        )
        assert rejected_audit.exists()
        assert rejected_audit.filter(pgh_label="insert").exists()


@pytest.mark.usefixtures("label_definitions")
class TestTrackingMixin:
    """Test that TrackingMixin works with polymorphic models"""

    def test_created_and_updated_timestamps(self):
        """Test that created_dt and updated_dt are tracked"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        label = AliasLabel.objects.create(flaw=flaw, name="test")

        assert label.created_dt is not None
        assert label.updated_dt is not None
        # Timestamps should be within 1 second of each other at creation
        assert abs((label.updated_dt - label.created_dt).total_seconds()) < 1

    def test_updated_dt_changes_on_save(self):
        """Test that updated_dt changes when label is updated"""
        flaw = FlawFactory(embargoed=False)
        AffectFactory(flaw=flaw)

        with freeze_time(datetime(2025, 1, 1, tzinfo=timezone.utc)):
            label = CollaboratorLabel.objects.create(
                flaw=flaw, name="test", state=CollaboratorLabel.State.NEW
            )
            original_updated = label.updated_dt

        with freeze_time(datetime(2025, 1, 2, tzinfo=timezone.utc)):
            label.state = CollaboratorLabel.State.DONE
            label.save()
            label.refresh_from_db()

        assert label.updated_dt > original_updated
