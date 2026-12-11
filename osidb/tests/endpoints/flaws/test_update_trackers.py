from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from django.utils import timezone as django_timezone
from rest_framework import status

from apps.trackers.bugzilla.save import TrackerBugzillaSaver
from osidb.models import Affect, Impact, Tracker
from osidb.sync_manager import BZTrackerDownloadManager
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsProductFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

pytestmark = pytest.mark.unit


class TestEndpointsFlawsUpdateTrackers:
    """
    tests of consecutive tracker update trigger
    which may result from /flaws endpoint PUT calls
    """

    def test_filter(self, auth_client, test_api_uri):
        """
        test that the tracker update is triggered when expected only
        """
        flaw = FlawFactory(impact="LOW")
        ps_product1 = PsProductFactory(business_unit="Corporate")
        ps_module1 = PsModuleFactory(ps_product=ps_product1)
        ps_update_stream11 = PsUpdateStreamFactory(ps_module=ps_module1)
        affect1 = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream11.name,
        )
        tracker1 = TrackerFactory(
            affects=[affect1],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream11.name,
            status="NEW",
            type=Tracker.BTS2TYPE[ps_module1.bts_name],
        )
        # one more community affect-tracker context
        ps_product2 = PsProductFactory(business_unit="Community")
        ps_module2 = PsModuleFactory(ps_product=ps_product2)
        ps_update_stream2 = PsUpdateStreamFactory(ps_module=ps_module2)
        affect3 = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream2.name,
        )
        TrackerFactory(
            affects=[affect3],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream2.name,
            status="NEW",
            type=Tracker.BTS2TYPE[ps_module2.bts_name],
        )
        # create CLOSED tracker last to ensure it's processed after the NEW tracker
        # (the production code returns early when encountering a closed tracker)
        # We need to ensure affect2 has a later created_dt so it's processed last
        from datetime import timedelta

        from django.utils import timezone as django_timezone

        ps_update_stream12 = PsUpdateStreamFactory(ps_module=ps_module1)
        # Get the latest created_dt from existing affects to ensure affect2 comes last
        latest_created_dt = max(
            (affect.created_dt for affect in [affect1, affect3] if affect.created_dt),
            default=django_timezone.now(),
        )
        # Create affect2 with an explicit later timestamp
        affect2 = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream12.name,
            created_dt=latest_created_dt + timedelta(seconds=1),
        )
        TrackerFactory(
            affects=[affect2],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream12.name,
            status="CLOSED",  # already resolved
            type=Tracker.BTS2TYPE[ps_module1.bts_name],
        )
        # Refresh flaw to ensure we have the latest state
        flaw.refresh_from_db()

        flaw_data = {
            "comment_zero": flaw.comment_zero,
            "embargoed": flaw.embargoed,
            "impact": "MODERATE",  # tracker update trigger
            "title": flaw.title,
            "updated_dt": flaw.updated_dt,
        }

        # enable autospec to get self as part of the method call args
        with patch.object(Tracker, "save", autospec=True) as mock_save:
            response = auth_client().put(
                f"{test_api_uri}/flaws/{flaw.uuid}",
                flaw_data,
                format="json",
                HTTP_BUGZILLA_API_KEY="SECRET",
                HTTP_JIRA_API_KEY="SECRET",
            )
            assert response.status_code == status.HTTP_200_OK
            assert mock_save.call_count == 1  # only non-closed and non-community
            assert [tracker1.uuid] == [
                args[0][0].uuid for args in mock_save.call_args_list
            ]

    def test_closed_tracker_does_not_skip_later_open_trackers(
        self, auth_client, test_api_uri
    ):
        """
        A closed tracker encountered while iterating a flaw's affects must not
        stop later (open) trackers from being updated. Regression test: the
        update_trackers loop used to `return` instead of `continue` on a
        closed, non-unembargoing tracker.
        """
        flaw = FlawFactory(impact="LOW")
        ps_module = PsModuleFactory()

        # affects.all() is ordered by (created_dt, uuid); pin created_dt
        # explicitly so the closed tracker is deterministically iterated
        # before the open one regardless of uuid tie-breaking
        now = django_timezone.now()

        # closed tracker, created first so it is iterated before the open one
        ps_update_stream1 = PsUpdateStreamFactory(ps_module=ps_module)
        affect_closed = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream1.name,
            created_dt=now,
        )
        TrackerFactory(
            affects=[affect_closed],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream1.name,
            status="CLOSED",
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        # open tracker, created after the closed one
        ps_update_stream2 = PsUpdateStreamFactory(ps_module=ps_module)
        affect_open = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream2.name,
            created_dt=now + timedelta(seconds=1),
        )
        tracker_open = TrackerFactory(
            affects=[affect_open],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream2.name,
            status="NEW",
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        flaw_data = {
            "comment_zero": flaw.comment_zero,
            "embargoed": flaw.embargoed,
            "impact": "MODERATE",  # tracker update trigger
            "title": flaw.title,
            "updated_dt": flaw.updated_dt,
        }

        with patch.object(Tracker, "save", autospec=True) as mock_save:
            response = auth_client().put(
                f"{test_api_uri}/flaws/{flaw.uuid}",
                flaw_data,
                format="json",
                HTTP_BUGZILLA_API_KEY="SECRET",
                HTTP_JIRA_API_KEY="SECRET",
            )
            assert response.status_code == status.HTTP_200_OK
            saved_uuids = [args[0][0].uuid for args in mock_save.call_args_list]
            assert tracker_open.uuid in saved_uuids

    # Nested pytest necessary despite the performance drawback because the relevant logic
    # has nested complex conditions.
    @pytest.mark.parametrize(
        "btsname, tracker_meta_attr,flaw_to_create_2, flaw_to_update_2, triggered_2",
        [
            ("bugzilla", {"test": "1"}, {}, {}, False),
            ("jboss", {"test": "1"}, {}, {}, False),
            (
                "jboss",
                {"jira_issuetype": "Vulnerability"},
                {"components": ["foo", "bar"]},
                {"components": ["foo", "baRRR"]},
                True,
            ),
            (
                "jboss",
                {"jira_issuetype": "Bug"},
                {"components": ["foo", "bar"]},
                {"components": ["foo", "baRRR"]},
                False,
            ),
            (
                "jboss",
                {"jira_issuetype": "Vulnerability"},
                {"components": ["foo", "bar"]},
                {},
                False,
            ),
            # Shouldn't happen but better be safe than sorry:
            (
                "bugzilla",
                {"jira_issuetype": "Vulnerability"},
                {"components": ["foo", "bar"]},
                {"components": ["foo", "baRRR"]},
                False,
            ),
        ],
    )
    @pytest.mark.parametrize(
        "to_create,to_update,triggered",
        [
            ({"title": "old"}, {"title": "new"}, False),
            ({"comment_zero": "old"}, {"comment_zero": "new"}, False),
            ({"cve_id": "CVE-2000-1111"}, {"cve_id": "CVE-2000-1111"}, False),
            ({"cve_id": "CVE-2000-1111"}, {"cve_id": "CVE-2000-2222"}, True),
            ({"impact": "IMPORTANT"}, {"impact": "LOW"}, True),
            ({"impact": "MODERATE"}, {"impact": "IMPORTANT"}, True),
            ({"source": "DEBIAN"}, {"source": "GENTOO"}, False),
            (
                {"major_incident_state": ""},
                {"major_incident_state": "MAJOR_INCIDENT_REQUESTED"},
                False,
            ),
            (
                {"major_incident_state": "MAJOR_INCIDENT_REQUESTED"},
                {"major_incident_state": "MAJOR_INCIDENT_APPROVED"},
                True,
            ),
            (
                {"major_incident_state": "MAJOR_INCIDENT_APPROVED"},
                {"major_incident_state": "EXPLOITS_KEV_APPROVED"},
                True,
            ),
            (
                # set to embargoed so we cannot fail
                # on past but not performed unembargo
                {
                    "embargoed": False,
                    "unembargo_dt": datetime(2011, 1, 1, tzinfo=timezone.utc),
                },
                {"unembargo_dt": datetime(2012, 1, 1, tzinfo=timezone.utc)},
                True,
            ),
        ],
    )
    def test_trigger(
        self,
        auth_client,
        test_api_uri,
        to_create,
        to_update,
        triggered,
        btsname,
        tracker_meta_attr,
        flaw_to_create_2,
        flaw_to_update_2,
        triggered_2,
    ):
        """
        test that the tracker update is triggered when expected only
        """
        flaw_create_dict = {}
        flaw_create_dict.update(to_create)
        flaw_create_dict.update(flaw_to_create_2)
        flaw = FlawFactory(**flaw_create_dict)
        ps_module = PsModuleFactory(bts_name=btsname)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            impact=Impact.NOVALUE,
        )
        TrackerFactory(
            affects=[affect],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
            meta_attr=tracker_meta_attr,
        )

        flaw_data = {
            "comment_zero": flaw.comment_zero,
            "embargoed": flaw.embargoed,
            "title": flaw.title,
            "updated_dt": flaw.updated_dt,
        }
        flaw_update_dict = {}
        flaw_update_dict.update(to_update)
        flaw_update_dict.update(flaw_to_update_2)
        for attribute, value in flaw_update_dict.items():
            flaw_data[attribute] = value

        with patch.object(Tracker, "save") as mock_save:
            response = auth_client().put(
                f"{test_api_uri}/flaws/{flaw.uuid}",
                flaw_data,
                format="json",
                HTTP_BUGZILLA_API_KEY="SECRET",
                HTTP_JIRA_API_KEY="SECRET",
            )
            assert response.status_code == status.HTTP_200_OK
            assert mock_save.called == (triggered or triggered_2)

    def test_skip_non_migrated_trackers(
        self,
        auth_client,
        enable_bz_tracker_sync,
        monkeypatch,
        test_api_uri,
    ):
        """
        test that Bugzilla trackers are not synced to Bugzilla on a flaw change

        Bugzilla trackers are create-only community trackers filed via the tracker
        API; a flaw change never triggers a Bugzilla tracker sync (only Jira
        trackers are synced on a flaw/affect change)
        """
        flaw = FlawFactory(impact="IMPORTANT")
        ps_module1 = PsModuleFactory(bts_name="bugzilla")
        ps_update_stream1 = PsUpdateStreamFactory(ps_module=ps_module1)
        affect1 = AffectFactory(
            flaw=flaw,
            impact=Impact.NOVALUE,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream1.name,
        )
        TrackerFactory(
            affects=[affect1],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream1.name,
            status="NEW",
            type=Tracker.BTS2TYPE[ps_module1.bts_name],
        )
        ps_module2 = PsModuleFactory(bts_name="jboss")
        ps_update_stream2 = PsUpdateStreamFactory(ps_module=ps_module2)
        affect2 = AffectFactory(
            flaw=flaw,
            impact=Impact.NOVALUE,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream2.name,
        )
        tracker2 = TrackerFactory.build(
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream2.name,
            status="NEW",
            type="BUGZILLA",  # tracker typy and BTS mismatch
        )
        tracker2.save(raise_validation_error=False)
        tracker2.affects.add(affect2)

        flaw_data = {
            "comment_zero": flaw.comment_zero,
            "embargoed": flaw.embargoed,
            "impact": "MODERATE",  # tracker update trigger
            "title": flaw.title,
            "updated_dt": flaw.updated_dt,
        }

        monkeypatch.setattr(
            BZTrackerDownloadManager, "schedule", lambda *args, **kwargs: None
        )
        # enable autospec to get self as part of the method call args
        with patch.object(TrackerBugzillaSaver, "save", autospec=True) as mock_save:
            response = auth_client().put(
                f"{test_api_uri}/flaws/{flaw.uuid}",
                flaw_data,
                format="json",
                HTTP_BUGZILLA_API_KEY="SECRET",
                HTTP_JIRA_API_KEY="SECRET",
            )
            assert response.status_code == status.HTTP_200_OK
            # Bugzilla trackers are never synced to Bugzilla on a flaw change
            assert mock_save.call_count == 0
