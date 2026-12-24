"""
Tracker model related tests
"""

from contextlib import contextmanager, nullcontext
from unittest.mock import patch

import psycopg
import pytest
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import OperationalError, connection, transaction
from django.db.transaction import TransactionManagementError
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from freezegun import freeze_time

from apps.taskman.service import TaskResolution
from osidb.core import generate_acls
from osidb.models import Affect, BULabel, Flaw, Tracker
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
            flaw=flaw or FlawFactory(embargoed=False),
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

    @pytest.mark.parametrize(
        "scenario",
        [
            "link_new_affect",
            "unchanged_link",
            "unlinked_affect",
            "unlink_and_link",
            "unchanged_and_new_affect",
            "two_affects_of_one_flaw",
            "duplicate_declines_to_steal",
        ],
    )
    def test_relink_returns_flaw_ids_of_changed_links(self, scenario):
        """
        relink_affects returns the UUIDs of the flaws whose affects
        actually changed their tracker link - both directions, collapsed
        per flaw - so that the callers reclassify exactly the flaws whose
        workflow may have moved; links that do not change are not
        reported as no reclassification is needed for them (OSIDB-5840)
        """
        ps_module, ps_update_stream = self._stream()

        if scenario == "two_affects_of_one_flaw":
            flaw = FlawFactory(embargoed=False)
            affect1 = self._affect(
                ps_update_stream, ps_component="component-1", flaw=flaw
            )
            affect2 = self._affect(
                ps_update_stream, ps_component="component-2", flaw=flaw
            )
            tracker = self._tracker(ps_module, ps_update_stream, "Done")
            target, expected = [affect1, affect2], {flaw.uuid}
        elif scenario == "duplicate_declines_to_steal":
            affect = self._affect(ps_update_stream)
            relevant = self._tracker(
                ps_module, ps_update_stream, "Done", affects=[affect]
            )
            duplicate = self._tracker(ps_module, ps_update_stream, "Duplicate")
            tracker, target, expected = duplicate, [affect], set()
        elif scenario == "unchanged_link":
            affect = self._affect(ps_update_stream)
            tracker = self._tracker(
                ps_module, ps_update_stream, "Done", affects=[affect]
            )
            target, expected = [affect], set()
        elif scenario == "unlinked_affect":
            affect = self._affect(ps_update_stream)
            tracker = self._tracker(
                ps_module, ps_update_stream, "Done", affects=[affect]
            )
            target, expected = [], {affect.flaw_id}
        elif scenario == "unlink_and_link":
            dropped = self._affect(ps_update_stream)
            newcomer = self._affect(ps_update_stream)
            tracker = self._tracker(
                ps_module, ps_update_stream, "Done", affects=[dropped]
            )
            target, expected = [newcomer], {dropped.flaw_id, newcomer.flaw_id}
        elif scenario == "unchanged_and_new_affect":
            stays = self._affect(ps_update_stream)
            newcomer = self._affect(ps_update_stream)
            tracker = self._tracker(
                ps_module, ps_update_stream, "Done", affects=[stays]
            )
            target, expected = [stays, newcomer], {newcomer.flaw_id}
        else:  # link_new_affect
            affect = self._affect(ps_update_stream)
            tracker = self._tracker(ps_module, ps_update_stream, "Done")
            target, expected = [affect], {affect.flaw_id}

        assert tracker.relink_affects(target) == expected

        if scenario == "duplicate_declines_to_steal":
            # no link changed, so the relevant link must be kept
            affect.refresh_from_db()
            assert affect.tracker == relevant

    def test_relink_decides_duplicate_preference_on_fresh_link_state(self):
        """
        the duplicate preference is decided on the link state re-read
        under the flaw lock, not on the caller's snapshot: the sync
        callers load the affects before opening the transaction, so a
        concurrent sync may re-point an affect after the load - an
        incoming duplicate must keep its hands off an affect that is
        freshly linked to a relevant tracker even though the stale
        instance still looks untracked (OSIDB-5840)
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        relevant = self._tracker(ps_module, ps_update_stream, "Done")
        duplicate = self._tracker(ps_module, ps_update_stream, "Duplicate")

        # the caller's snapshot was taken before the concurrent sync
        # linked the affect to the relevant tracker
        stale_affect = Affect.objects.get(pk=affect.pk)
        assert stale_affect.tracker is None

        with transaction.atomic():
            # a concurrent relevant sync re-pointed the affect after the
            # snapshot was loaded - a plain update with no signals
            Affect.objects.filter(pk=affect.pk).update(tracker_id=relevant.pk)
            assert duplicate.relink_affects([stale_affect]) == set()

        affect.refresh_from_db()
        assert affect.tracker == relevant
        assert duplicate.affects.count() == 0

    def test_relink_relinks_target_moved_away_while_locking(self, monkeypatch):
        """
        the newly linked affects are computed from the fresh post-lock
        link state, not from the pre-lock current snapshot: a concurrent
        relink may move a target affect to another relevant tracker while
        the flaw locks are being taken, and this newly synced tracker must
        win it back - the stale snapshot still contains the affect as
        already linked here, so the old snapshot-based computation
        performed no write at all and silently left the affect with the
        other tracker (OSIDB-5840)
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        tracker = self._tracker(ps_module, ps_update_stream, "Done", affects=[affect])
        other = self._tracker(ps_module, ps_update_stream, "Won't Do")

        # a concurrent relink of the other relevant tracker commits when
        # this relink takes the flaw locks - after its pre-lock current
        # read already saw the affect here: simulate it with a signal-free
        # move landing exactly on the lock query, once
        moved = False
        real_select_for_update = Flaw._base_manager.select_for_update

        def move_and_lock(*args, **kwargs):
            nonlocal moved
            if not moved:
                moved = True
                Affect.objects.filter(pk=affect.pk).update(tracker_id=other.pk)
            return real_select_for_update(*args, **kwargs)

        monkeypatch.setattr(Flaw._base_manager, "select_for_update", move_and_lock)

        with transaction.atomic():
            assert tracker.relink_affects([affect]) == {affect.flaw_id}

        # the newly synced relevant tracker wins the affect back
        affect.refresh_from_db()
        assert affect.tracker == tracker

    @contextmanager
    def _flaw_lock_held_elsewhere(self, flaw):
        """
        hold the flaw row lock from a separate database connection the way
        a concurrent unembargo() does: the flaw save takes FOR NO KEY
        UPDATE on the flaw row and keeps it until its transaction commits
        """
        if flaw is None:
            # no concurrent lock - the control case
            yield
            return

        conn = psycopg.connect(**connection.get_connection_params())
        try:
            with conn.cursor() as cursor:
                # see the flaw rows just like the bypass_rls fixture does
                cursor.execute(
                    "SELECT set_config('osidb.acl', %s, false)",
                    [",".join(generate_acls(settings.ALL_GROUPS))],
                )
                cursor.execute(
                    "SELECT uuid FROM osidb_flaw WHERE uuid = %s FOR NO KEY UPDATE",
                    [flaw.uuid],
                )
                assert cursor.fetchone() is not None, "flaw invisible to the locker"
            yield
        finally:
            # closing rolls back and so releases the lock
            conn.close()

    @pytest.mark.django_db(transaction=True)
    @pytest.mark.parametrize(
        "lock_target",
        ["kept", "newcomer", "dropped", None],
    )
    def test_relink_locks_flaws_before_writing_affects(self, lock_target):
        """
        the flaws of all affects whose links a relink may write - kept,
        newly linked and unlinked alike - are locked before any affect
        row is written: unembargo() saves the flaw first and only then
        locks its affects, so the relink must take the flaw lock first
        too or the two can deadlock with each other (OSIDB-5840)

        the separate connection simulates the concurrent unembargo by
        holding the flaw row lock, lock_timeout makes the relink fail
        fast on it; with nothing locked the relink must work as before
        """
        ps_module, ps_update_stream = self._stream()
        kept = self._affect(ps_update_stream)
        newcomer = self._affect(ps_update_stream)
        dropped = self._affect(ps_update_stream)
        tracker = self._tracker(
            ps_module, ps_update_stream, "Done", affects=[kept, dropped]
        )
        locked_flaw = {
            "kept": kept.flaw,
            "newcomer": newcomer.flaw,
            "dropped": dropped.flaw,
        }.get(lock_target)

        catcher = (
            pytest.raises(OperationalError, match="lock timeout")
            if locked_flaw
            else nullcontext()
        )
        with (
            self._flaw_lock_held_elsewhere(locked_flaw),
            CaptureQueriesContext(connection) as context,
            catcher,
            transaction.atomic(),
        ):
            with connection.cursor() as cursor:
                # fail fast on the held lock instead of waiting out the
                # deadlock detector default
                cursor.execute("SET LOCAL lock_timeout = '250ms'")
            tracker.relink_affects([kept, newcomer])

        affect_write_queries = [
            query["sql"]
            for query in context.captured_queries
            if query["sql"].startswith('UPDATE "osidb_affect"')
        ]
        if locked_flaw:
            # the flaw lock is waited on strictly before any affect write
            assert not affect_write_queries
        else:
            # nothing locked - the relink must behave exactly as before
            assert affect_write_queries
            kept.refresh_from_db()
            newcomer.refresh_from_db()
            dropped.refresh_from_db()
            assert kept.tracker == tracker
            assert newcomer.tracker == tracker
            assert dropped.tracker is None

    def test_relink_flaw_lock_query_runs_before_affect_writes(self):
        """
        the flaw lock is taken by a single FOR NO KEY UPDATE query ordered
        by pk - matching the lock mode of the concurrent unembargo() flaw
        save and keeping concurrent relinks sharing flaws deadlock-free -
        and it is issued before the first affect link write
        """
        ps_module, ps_update_stream = self._stream()
        newcomer = self._affect(ps_update_stream)
        tracker = self._tracker(ps_module, ps_update_stream, "Done")

        with CaptureQueriesContext(connection) as context:
            tracker.relink_affects([newcomer])

        lock_indexes = [
            index
            for index, query in enumerate(context.captured_queries)
            if "FOR NO KEY UPDATE" in query["sql"]
        ]
        affect_write_indexes = [
            index
            for index, query in enumerate(context.captured_queries)
            if query["sql"].startswith('UPDATE "osidb_affect"')
        ]
        assert len(lock_indexes) == 1
        lock_query = context.captured_queries[lock_indexes[0]]["sql"]
        assert 'FROM "osidb_flaw"' in lock_query
        assert "ORDER BY" in lock_query
        assert affect_write_indexes
        assert affect_write_indexes[0] > lock_indexes[0]

    @pytest.mark.django_db(transaction=True)
    def test_relink_outside_transaction_is_rejected(self):
        """
        relink_affects must be called inside a transaction - its flaw
        locking query cannot run outside one; both sync_manager callers
        wrap it in transaction.atomic() and an accidental bare call must
        fail loudly instead of writing links without the lock
        """
        ps_module, ps_update_stream = self._stream()
        affect = self._affect(ps_update_stream)
        tracker = self._tracker(ps_module, ps_update_stream, "Done")

        with pytest.raises(TransactionManagementError):
            tracker.relink_affects([affect])
