"""
Bugzilla specific tracker test cases
"""

import json

import pytest

from apps.trackers.bugzilla.query import TrackerBugzillaQueryBuilder
from apps.trackers.exceptions import TrackerCreationError
from osidb.models import Affect, Impact, Tracker
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)


def community_ps_module(**kwargs):
    """
    build a community Bugzilla PS module

    Bugzilla trackers are supported for community products only
    """
    kwargs.setdefault("bts_name", "bugzilla")
    kwargs.setdefault("ps_product__business_unit", "Community")
    return PsModuleFactory(**kwargs)


class TestTrackerBugzillaQueryBuilder:
    """
    test Bugzilla tracker query building
    """

    @pytest.mark.parametrize("flaw_count", [1, 2, 3])
    def test_generate_blocks(self, flaw_count):
        """
        test that the query for the flaws to be blocked by the tracker is correctly generated
        """
        ps_module = community_ps_module()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affects, flaw_ids = [], []
        for idx in range(flaw_count):
            affect = AffectFactory(
                flaw__bz_id=idx,
                flaw__embargoed=False,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                ps_update_stream=ps_update_stream.name,
                ps_component="component",
            )
            affects.append(affect)
            flaw_ids.append(affect.flaw.bz_id)

        tracker = TrackerFactory(
            affects=affects,
            external_system_id=None,
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        query = TrackerBugzillaQueryBuilder(tracker).query

        assert "blocks" in query
        assert sorted(query["blocks"]) == sorted(flaw_ids)

    @pytest.mark.parametrize("flaw_count", [1, 2, 3])
    def test_generate_whiteboard(self, flaw_count):
        """
        test that the tracker whiteboard contains all the related flaws
        this is especially needed for linking the non-Bugzilla flaws
        """
        ps_module = community_ps_module()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affects, flaw_uuids = [], []
        for idx in range(flaw_count):
            affect = AffectFactory(
                flaw__bz_id=f"{idx}",
                flaw__embargoed=False,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                ps_update_stream=ps_update_stream.name,
                ps_component="component",
            )
            affects.append(affect)
            flaw_uuids.append(str(affect.flaw.uuid))

        tracker = TrackerFactory(
            affects=affects,
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        query = TrackerBugzillaQueryBuilder(tracker).query

        assert "whiteboard" in query
        whiteboard = json.loads(query["whiteboard"])
        assert "flaws" in whiteboard
        assert sorted(whiteboard["flaws"]) == sorted(flaw_uuids)

    @pytest.mark.parametrize(
        "ps_component,component_overrides,bz_component",
        [
            ("podman", {}, "podman"),
            ("container-tools:rhel8/podman", {}, "podman"),
            ("docker", {"docker": "podman"}, "podman"),
        ],
    )
    def test_generate_product_info(
        self, ps_component, component_overrides, bz_component
    ):
        """
        test that the product info query is correctly generated

        the component is resolved through the overrides, the split-off and
        finally the identity
        """
        ps_module = community_ps_module(
            bts_key="Fedora",
            component_overrides=component_overrides,
        )
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            flaw__embargoed=False,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            ps_update_stream=ps_update_stream.name,
            ps_component=ps_component,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        query = TrackerBugzillaQueryBuilder(tracker).query

        assert query["product"] == ps_module.bts_key
        assert query["component"] == bz_component  # this is what we mainly test here
        assert "sub_components" not in query
        assert query["version"] == ps_update_stream.version

    @pytest.mark.parametrize(
        "impact,priority_severity",
        [
            (Impact.LOW, "low"),
            (Impact.MODERATE, "medium"),
            (Impact.IMPORTANT, "high"),
            (Impact.CRITICAL, "urgent"),
        ],
    )
    def test_generate_priority_severity(self, impact, priority_severity):
        """
        test that priority and severity fields are correctly set
        """
        ps_module = community_ps_module()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        flaw = FlawFactory(embargoed=False, impact=impact)
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=None,  # no override here
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        query = TrackerBugzillaQueryBuilder(tracker).query

        assert query["priority"] == priority_severity
        assert query["severity"] == priority_severity

    def test_generate_keywords(self):
        """
        test that the expected keywords are in the query
        """
        ps_module = community_ps_module()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            flaw__embargoed=False,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=False,
            external_system_id=None,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        query = TrackerBugzillaQueryBuilder(tracker).query

        assert query["keywords"] == ["Security", "SecurityTracking"]

    def test_check_fileable_non_community(self):
        """
        test that a Bugzilla tracker cannot be filed for a non-community product
        """
        ps_module = PsModuleFactory(
            bts_name="bugzilla", ps_product__business_unit="Red Hat"
        )
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affect = AffectFactory(
            flaw__embargoed=False,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=False,
            external_system_id=None,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        with pytest.raises(
            TrackerCreationError, match="filed for community products only"
        ):
            TrackerBugzillaQueryBuilder(tracker).query

    def test_check_fileable_embargoed(self):
        """
        test that an embargoed Bugzilla tracker cannot be filed
        """
        ps_module = community_ps_module()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        flaw = FlawFactory(embargoed=True)
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=True,
            external_system_id=None,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        with pytest.raises(
            TrackerCreationError, match="must not be filed while embargoed"
        ):
            TrackerBugzillaQueryBuilder(tracker).query
