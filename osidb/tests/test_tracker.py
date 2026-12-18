"""
Tracker model related tests
"""

from unittest.mock import patch

import pytest
from django.core.exceptions import ValidationError
from django.utils import timezone
from freezegun import freeze_time

from apps.taskman.service import TaskResolution
from osidb.models import Affect, BULabel, Flaw, Impact, Tracker
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

pytestmark = pytest.mark.unit


class TestTracker:
    @pytest.mark.parametrize(
        "flaw1_impact,flaw2_impact,affect1_impact,affect2_impact,expected_impact",
        [
            ("IMPORTANT", "CRITICAL", "IMPORTANT", "CRITICAL", "CRITICAL"),
            ("MODERATE", "IMPORTANT", "MODERATE", "MODERATE", "MODERATE"),
            ("LOW", "IMPORTANT", "", "", "IMPORTANT"),
            ("LOW", "LOW", "", "LOW", "LOW"),
        ],
    )
    def test_aggregeted_impact(
        self,
        flaw1_impact,
        flaw2_impact,
        affect1_impact,
        affect2_impact,
        expected_impact,
    ):
        """
        test that the aggregated impact is properly computed
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw1 = FlawFactory(impact=flaw1_impact)
        flaw2 = FlawFactory(embargoed=flaw1.embargoed, impact=flaw2_impact)

        affect1 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            flaw=flaw1,
            ps_update_stream=ps_update_stream.name,
            impact=affect1_impact,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect2 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            flaw=flaw2,
            ps_update_stream=ps_update_stream.name,
            impact=affect2_impact,
            ps_component=affect1.ps_component,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        tracker = TrackerFactory(
            affects=[affect1, affect2],
            embargoed=flaw1.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        assert tracker.aggregated_impact == expected_impact

    @pytest.mark.enable_signals
    def test_last_impact_increase(self):
        """
        Test that the last impact increase date is correctly recorded in the tracker.
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        # pin the flaw impacts so the affect overrides can later be raised to
        # MODERATE without exceeding their flaw impact
        flaw1 = FlawFactory(embargoed=False, impact="MODERATE")
        flaw2 = FlawFactory(embargoed=flaw1.embargoed, impact="MODERATE")
        affect1 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            flaw=flaw1,
            ps_update_stream=ps_update_stream.name,
            impact="LOW",
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect2 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            flaw=flaw2,
            ps_update_stream=ps_update_stream.name,
            impact="LOW",
            ps_component=affect1.ps_component,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        tracker = TrackerFactory(
            affects=[affect1, affect2],
            embargoed=flaw1.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        # If it has never increased it should not contain a value
        assert tracker.last_impact_increase_dt is None

        modify_dt = timezone.datetime(2050, 10, 19)

        with freeze_time(modify_dt):
            affect1.impact = "MODERATE"
            affect1.save()

        # Get updated tracker instance
        tracker = Tracker.objects.get(uuid=tracker.uuid)
        assert tracker.last_impact_increase_dt == modify_dt.astimezone(
            timezone.get_current_timezone()
        )

        # If the aggregated impact doesn't increase, even if one of the
        # related affects increases its impact, do not modify the datetime
        old_modify_dt = modify_dt
        modify_dt = timezone.datetime(2050, 10, 23)
        with freeze_time(modify_dt):
            affect2.impact = "MODERATE"
            affect2.save()
        tracker = Tracker.objects.get(uuid=tracker.uuid)
        assert tracker.last_impact_increase_dt == old_modify_dt.astimezone(
            timezone.get_current_timezone()
        )

        # If the affects have no impact, it will use the flaw's impact
        flaw = FlawFactory(embargoed=False, impact="LOW")
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            impact="",
            resolution=Affect.AffectResolution.DELEGATED,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        assert tracker.last_impact_increase_dt is None
        modify_dt = timezone.datetime(2050, 10, 23)
        with freeze_time(modify_dt):
            flaw.impact = "MODERATE"
            flaw.save()
        tracker = Tracker.objects.get(uuid=tracker.uuid)
        assert tracker.last_impact_increase_dt == modify_dt.astimezone(
            timezone.get_current_timezone()
        )

    def test_is_unacked(self):
        """
        test that (un)acked property works correctly
        """
        ps_module = PsModuleFactory()
        acked_ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            unacked_to_ps_module=None,
        )
        unacked_ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            unacked_to_ps_module=ps_module,
        )

        affect1 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=acked_ps_update_stream.name,
        )
        affect2 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=unacked_ps_update_stream.name,
        )

        acked_tracker = TrackerFactory(
            affects=[affect1],
            embargoed=affect1.flaw.embargoed,
            ps_update_stream=acked_ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        unacked_tracker = TrackerFactory(
            affects=[affect2],
            embargoed=affect2.flaw.embargoed,
            ps_update_stream=unacked_ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        assert acked_tracker.is_acked and not acked_tracker.is_unacked
        assert not unacked_tracker.is_acked and unacked_tracker.is_unacked

    def test_tracker_external_key_constraint(self):
        """
        test that multiple trackers can be created at the same time
        without external_system_id but two trackers can't have the
        same external_system_id after creation
        """
        ps_module = PsModuleFactory()
        stream1 = PsUpdateStreamFactory(ps_module=ps_module)
        stream2 = PsUpdateStreamFactory(ps_module=ps_module)

        affect1 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=stream1.name,
        )
        affect2 = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=stream2.name,
        )

        tracker1 = TrackerFactory(
            affects=[affect1],
            embargoed=affect1.flaw.embargoed,
            ps_update_stream=stream1.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
            external_system_id="",
        )
        tracker2 = TrackerFactory(
            affects=[affect2],
            embargoed=affect2.flaw.embargoed,
            ps_update_stream=stream2.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
            external_system_id="",
        )

        with pytest.raises(ValidationError):
            tracker1.external_system_id = "TEST-1"
            tracker1.save()
            tracker2.external_system_id = "TEST-1"
            tracker2.save()

    @pytest.mark.parametrize(
        "resolution,justification,expected_justification",
        [
            (
                "Not a Bug",
                "Inline Mitigations already Exist",
                "Inline Mitigations already Exist",
            ),
            (
                "Not a Bug",
                "Vulnerable Code not Present",
                "Vulnerable Code not Present",
            ),
            ("Done", "Inline Mitigations already Exist", ""),
        ],
    )
    def test_delegated_not_affected_justifications(
        self,
        resolution,
        justification,
        expected_justification,
    ):
        """
        Test that the delegated not affected justification for affects based on its tracker is
        correctly computed.
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(embargoed=False)
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        TrackerFactory(
            affects=[affect],
            embargoed=flaw.embargoed,
            ps_update_stream=stream.name,
            type=Tracker.TrackerType.JIRA,
            resolution=resolution,
            not_affected_justification=justification,
        )
        assert affect.delegated_not_affected_justification == expected_justification


class TestTrackerValidators:
    def test_validate_good(self):
        """
        test that no validator complains about valid tracker
        """
        try:
            flaw = FlawFactory()
            ps_module = PsModuleFactory()
            ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
            affect = AffectFactory(
                flaw=flaw,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                resolution=Affect.AffectResolution.DELEGATED,
                ps_update_stream=ps_update_stream.name,
            )
            # do not raise here
            # validation is run on save
            TrackerFactory(
                affects=[affect],
                embargoed=flaw.embargoed,
                type=Tracker.BTS2TYPE[ps_module.bts_name],
                ps_update_stream=ps_update_stream.name,
            )
        except ValidationError:
            pytest.fail("Tracker creation should not fail here")

    def test_validate_no_affect(self):
        """
        test that creation of a tracker without an affect results in an exception
        """
        ps_update_stream = PsUpdateStreamFactory()

        with pytest.raises(
            ValidationError,
            match="Tracker must be associated with an affect",
        ):
            TrackerFactory(
                ps_update_stream=ps_update_stream.name,
            )

    def test_validate_no_ps_update_stream(self):
        """
        test that creation of a tracker without a valid PS update stream results in an exception
        """
        flaw = FlawFactory()
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )

        with pytest.raises(
            ValidationError,
            match="Tracker must be associated with a valid PS update stream",
        ):
            TrackerFactory(
                affects=[affect],
                embargoed=flaw.embargoed,
                type=Tracker.BTS2TYPE[ps_module.bts_name],
                ps_update_stream="unknown",
            )

    def test_validate_multi_flaw_tracker_ps_module(self):
        """
        test that a multi-flaw tracker is always associated
        with affects with the same PS module only
        """
        flaw1 = FlawFactory()
        flaw2 = FlawFactory()
        ps_update_stream1 = PsUpdateStreamFactory()
        ps_update_stream2 = PsUpdateStreamFactory()
        affect1 = AffectFactory(
            flaw=flaw1,
            ps_update_stream=ps_update_stream1.name,
            ps_component="component",
        )
        affect2 = AffectFactory(
            flaw=flaw2,
            ps_update_stream=ps_update_stream2.name,
            ps_component="component",
        )
        with pytest.raises(
            ValidationError,
            match="Tracker must be associated only with affects with the same PS update stream",
        ):
            TrackerFactory(affects=[affect1, affect2])

    def test_validate_multi_flaw_tracker_ps_component(self):
        """
        test that a multi-flaw tracker is always associated
        with affects with the same PS component only
        """
        flaw1 = FlawFactory()
        flaw2 = FlawFactory()
        ps_update_stream = PsUpdateStreamFactory()
        affect1 = AffectFactory(
            flaw=flaw1,
            ps_update_stream=ps_update_stream.name,
            ps_component="firts",
        )
        affect2 = AffectFactory(
            flaw=flaw2,
            ps_update_stream=ps_update_stream.name,
            ps_component="second",
        )
        with pytest.raises(
            ValidationError,
            match="Tracker must be associated only with affects with the same PS component",
        ):
            TrackerFactory(affects=[affect1, affect2])

    @pytest.mark.parametrize(
        "bts,tracker_type,raises",
        [
            ("bugzilla", Tracker.TrackerType.BUGZILLA, False),
            ("bugzilla", Tracker.TrackerType.JIRA, True),
            ("jboss", Tracker.TrackerType.BUGZILLA, True),
            ("jboss", Tracker.TrackerType.JIRA, False),
        ],
    )
    def test_validate_tracker_bts_match(self, bts, tracker_type, raises):
        """
        test that the tracker type corresponds to its BTS
        """
        ps_module = PsModuleFactory(bts_name=bts)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.NEW,
            ps_update_stream=ps_update_stream.name,
        )

        if raises:
            with pytest.raises(
                ValidationError,
                match="Tracker type and BTS mismatch:",
            ):
                TrackerFactory(
                    acl_read=affect.acl_read,
                    acl_write=affect.acl_write,
                    affects=[affect],
                    ps_update_stream=ps_update_stream.name,
                    type=tracker_type,
                )
        else:
            TrackerFactory(
                acl_read=affect.acl_read,
                acl_write=affect.acl_write,
                affects=[affect],
                ps_update_stream=ps_update_stream.name,
                type=tracker_type,
            )

    def test_validate_not_affected_justification(self):
        """
        Test that a Jira tracker closed as "Not a Bug" and no justification raises
        a validation error.
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(embargoed=False)
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
        )

        with pytest.raises(
            ValidationError,
        ):
            TrackerFactory(
                affects=[affect],
                embargoed=flaw.embargoed,
                type=Tracker.TrackerType.JIRA,
                ps_update_stream=ps_update_stream.name,
                resolution=TaskResolution.NOT_A_BUG,
                not_affected_justification="",
            )


class TestTrackerRelinkAffects:
    """
    tests for the duplicate-aware affect (re)linking - see
    Tracker.relink_affects and Tracker.is_duplicate
    """

    @pytest.mark.parametrize(
        "resolution,expected",
        [
            ("DUPLICATE", True),  # Bugzilla convention
            ("Duplicate", True),  # Jira convention
            ("migrated to JIRA", True),  # historical Bugzilla-to-Jira migration
            ("Done", False),
            ("Won't Do", False),
            ("", False),
        ],
    )
    def test_is_duplicate(self, resolution, expected):
        # pure property - no need to persist the tracker
        tracker = TrackerFactory.build(resolution=resolution)
        assert tracker.is_duplicate is expected

    def _stream(self):
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        return ps_module, ps_update_stream

    def _affect(self, ps_update_stream, ps_component="component", flaw=None):
        return AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            flaw=flaw if flaw is not None else FlawFactory(embargoed=False),
            ps_update_stream=ps_update_stream.name,
            ps_component=ps_component,
        )

    def _tracker(self, ps_module, ps_update_stream, resolution, affects=()):
        affects = list(affects)
        if affects:
            return TrackerFactory(
                affects=affects,
                embargoed=False,
                ps_update_stream=ps_update_stream.name,
                type=Tracker.BTS2TYPE[ps_module.bts_name],
                resolution=resolution,
            )
        # a freshly synced tracker has no affects linked yet (they get linked
        # afterwards); the factory would reject that on its post-save validation
        # so mirror what the collectors do and save without raising instead
        tracker = TrackerFactory.build(
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
            resolution=resolution,
        )
        tracker.save(raise_validation_error=False, auto_timestamps=False)
        return tracker

    def test_incoming_duplicate_does_not_steal_from_relevant(self):
        """
        a newly synced duplicate tracker must not unlink an affect already
        linked to a relevant tracker
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        relevant = self._tracker(ps_module, ps_update_stream, "Done", affects=[affect])
        duplicate = self._tracker(ps_module, ps_update_stream, "Duplicate")

        duplicate.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker == relevant
        assert duplicate.affects.count() == 0

    def test_relevant_incoming_steals_from_duplicate(self):
        """
        a newly synced relevant tracker takes over an affect linked to a
        duplicate one
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        duplicate = self._tracker(
            ps_module, ps_update_stream, "Duplicate", affects=[affect]
        )
        relevant = self._tracker(ps_module, ps_update_stream, "Done")

        relevant.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker == relevant
        assert duplicate.affects.count() == 0

    def test_both_duplicate_last_synced_wins(self):
        """
        no special handling when both trackers are duplicates - the newly
        synced one wins as before
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        self._tracker(ps_module, ps_update_stream, "Duplicate", affects=[affect])
        incoming = self._tracker(ps_module, ps_update_stream, "Duplicate")

        incoming.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker == incoming

    def test_both_relevant_last_synced_wins(self):
        """
        no special handling when neither tracker is a duplicate - the newly
        synced one wins as before
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        self._tracker(ps_module, ps_update_stream, "Done", affects=[affect])
        incoming = self._tracker(ps_module, ps_update_stream, "Won't Do")

        incoming.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker == incoming

    def test_unlinked_affect_linked_even_by_duplicate(self):
        """
        a duplicate tracker still links to an affect that has no tracker at all
        - better a duplicate than nothing
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        duplicate = self._tracker(ps_module, ps_update_stream, "Duplicate")

        duplicate.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker == duplicate

    def test_incoming_migrated_does_not_steal_from_relevant(self):
        """
        migrated trackers are deprioritized just like duplicates - their newer
        relevant counterpart is preferred
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        relevant = self._tracker(ps_module, ps_update_stream, "Done", affects=[affect])
        migrated = self._tracker(ps_module, ps_update_stream, "migrated to JIRA")

        migrated.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker == relevant
        assert migrated.affects.count() == 0

    def test_affects_no_longer_covered_are_unlinked(self):
        """
        affects previously covered by the tracker but no longer in the target
        set are unlinked as before
        """
        ps_module, ps_update_stream = self._stream()
        kept = self._affect(ps_update_stream, ps_component="component")
        dropped = self._affect(ps_update_stream, ps_component="component")
        tracker = self._tracker(
            ps_module, ps_update_stream, "Done", affects=[kept, dropped]
        )

        tracker.relink_affects([kept])

        kept.refresh_from_db()
        dropped.refresh_from_db()
        assert kept.tracker == tracker
        assert dropped.tracker is None

    def test_multi_flaw_handled_per_affect(self):
        """
        for a multi-flaw tracker the preference is evaluated per affect: a
        duplicate incoming tracker keeps its hands off an affect already on a
        relevant tracker while still linking an unlinked one
        """
        ps_module, ps_update_stream = self._stream()
        on_relevant = self._affect(ps_update_stream, ps_component="component")
        unlinked = self._affect(ps_update_stream, ps_component="component")
        relevant = self._tracker(
            ps_module, ps_update_stream, "Done", affects=[on_relevant]
        )
        duplicate = self._tracker(ps_module, ps_update_stream, "Duplicate")

        duplicate.relink_affects([on_relevant, unlinked])

        on_relevant.refresh_from_db()
        unlinked.refresh_from_db()
        assert on_relevant.tracker == relevant
        assert unlinked.tracker == duplicate

    def test_relink_syncs_bu_label(self):
        """
        linking and unlinking happens through bulk updates without signals
        so the BU label is resynced explicitly - AFFECTED:DELEGATED affect
        is DONE only with a tracker linked
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        BULabel.sync_for_flaw(affect.flaw)
        label = BULabel.objects.get(flaw=affect.flaw, name=ps_module.ps_product.team)
        assert label.state == BULabel.State.NEW

        tracker = self._tracker(ps_module, ps_update_stream, "Done")
        tracker.relink_affects([affect])
        label.refresh_from_db()
        assert label.state == BULabel.State.DONE

        tracker.relink_affects([])
        label.refresh_from_db()
        assert label.state == BULabel.State.NEW

    def test_relink_unchanged_skips_bu_label_sync(self):
        """
        relinking with no link change does not resync the BU labels
        as it runs on every tracker download
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        tracker = self._tracker(ps_module, ps_update_stream, "Done", affects=[affect])

        with patch.object(BULabel, "sync_for_flaw") as sync_for_flaw:
            tracker.relink_affects([affect])

        sync_for_flaw.assert_not_called()

    @pytest.mark.enable_signals
    def test_relink_reclassifies_flaw(self):
        """
        linking and unlinking happens through bulk updates which fire no
        Affect post_save signals so the flaw is reclassified explicitly -
        the workflow requirement "has trackers" reads the affect-tracker
        link and is only satisfied once every delegated affect has one
        """
        ps_module, ps_update_stream = self._stream()
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-RELINK",
            impact=Impact.MODERATE,
            cwe_id="CWE-1",
            cve_description="description",
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
        )
        affect1 = self._affect(ps_update_stream, ps_component="one", flaw=flaw)
        affect2 = self._affect(ps_update_stream, ps_component="two", flaw=flaw)
        tracker1 = self._tracker(ps_module, ps_update_stream, "Done")
        tracker2 = self._tracker(ps_module, ps_update_stream, "Done")

        # both affects covered - the flaw walks to the end of the workflow
        tracker1.relink_affects([affect1])
        tracker2.relink_affects([affect2])
        flaw.refresh_from_db()
        assert flaw.workflow_state == "DONE"

        # both affects bare again - the flaw regresses
        tracker1.relink_affects([])
        tracker2.relink_affects([])
        flaw.refresh_from_db()
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # one affect covered is not enough - "has trackers" needs them all
        tracker1.relink_affects([affect1])
        flaw.refresh_from_db()
        assert flaw.workflow_state == "PRE_SECONDARY_ASSESSMENT"

        # the second link completes the requirement
        tracker2.relink_affects([affect2])
        flaw.refresh_from_db()
        assert flaw.workflow_state == "DONE"

    @pytest.mark.enable_signals
    def test_relink_rolls_back_links_when_reclassification_fails(self):
        """
        the link writes and the reclassification they trigger are one unit - a
        failure in the second must not leave the first committed, which is the
        exact half-applied state this whole fix exists to prevent
        """
        ps_module, ps_update_stream = self._stream()
        flaw = FlawFactory(
            embargoed=False,
            task_key="TASK-ROLLBACK",
            impact=Impact.MODERATE,
            cwe_id="CWE-1",
            cve_description="description",
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
        )
        affect = self._affect(ps_update_stream, ps_component="one", flaw=flaw)
        tracker = self._tracker(ps_module, ps_update_stream, "Done")

        with patch.object(Flaw, "save", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                tracker.relink_affects([affect])

        affect.refresh_from_db()
        assert affect.tracker is None
