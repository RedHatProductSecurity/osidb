"""
tracker common functionality test cases
"""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from apps.sla.models import SLAPolicy, SLOPolicy
from apps.sla.tests.test_framework import load_policies
from apps.trackers.bugzilla.query import TrackerBugzillaQueryBuilder
from apps.trackers.common import TrackerQueryBuilder
from apps.trackers.exceptions import (
    MissingVulnerabilityIssueFieldError,
)
from apps.trackers.jira.query import TrackerJiraQueryBuilder
from apps.trackers.models import JiraProjectFields
from osidb.models import Affect, Flaw, Impact, Tracker
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsProductFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)


class TestTrackerQueryBuilderSummary:
    """
    TrackerQueryBuilder summary related test cases
    """

    def test_basic(self):
        """
        test basic tracker summary generation
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert (
            tqb.summary == "CVE-2020-12345 large-component: serious flaw [deep-stream]"
        )

    @pytest.mark.parametrize(
        "cves,summary_cves",
        [
            ([None, None], ""),  # no CVEs
            ([None, "CVE-2000-1234"], "CVE-2000-1234 "),
            (["CVE-2000-11111", "CVE-2000-1234"], "CVE-2000-1234 CVE-2000-11111 "),
            (
                ["CVE-2003-1111", "CVE-2002-2222", "CVE-2001-3333"],
                "CVE-2001-3333 CVE-2002-2222 CVE-2003-1111 ",
            ),
            (
                ["CVE-2003-1111", "CVE-2002-2222", "CVE-2001-3333", None],
                "CVE-2001-3333 CVE-2002-2222 CVE-2003-1111 ",
            ),
            # too many CVEs to fit in the summary should be trimmed
            (
                [
                    "CVE-2000-11111",
                    "CVE-2000-11112",
                    "CVE-2000-11113",
                    "CVE-2000-11114",
                    "CVE-2000-11115",
                    "CVE-2000-11116",
                    "CVE-2000-11117",
                    "CVE-2000-11118",
                    "CVE-2000-11119",
                    "CVE-2000-11120",
                    "CVE-2000-11121",
                    "CVE-2000-11122",
                    "CVE-2000-11123",
                    "CVE-2000-11124",
                    "CVE-2000-11125",
                    "CVE-2000-11126",
                    "CVE-2000-11127",
                    "CVE-2000-11128",
                    "CVE-2000-11129",
                    "CVE-2000-11130",
                ],
                "CVE-2000-11111 CVE-2000-11112 CVE-2000-11113 CVE-2000-11114 "
                "CVE-2000-11115 CVE-2000-11116 CVE-2000-11117 CVE-2000-11118 CVE-2000-11119 "
                "CVE-2000-11120 CVE-2000-11121 CVE-2000-11122 CVE-2000-11123 ... ",
            ),
        ],
    )
    def test_multiple_flaws(self, cves, summary_cves):
        """
        test tracker with multiple flaws summary generation
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )

        affects = []
        for cve in cves:
            flaw = FlawFactory(
                cve_id=cve,
                embargoed=False,
                major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            )
            affects.append(
                AffectFactory(
                    flaw=flaw,
                    affectedness=Affect.AffectAffectedness.AFFECTED,
                    resolution=Affect.AffectResolution.DELEGATED,
                    ps_update_stream=ps_update_stream.name,
                    ps_component="large-component",
                )
            )

        tracker = TrackerFactory(
            affects=affects,
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert (
            tqb.summary == summary_cves + "large-component: various flaws [deep-stream]"
        )

    def test_description_too_long(self):
        """
        test tracker summary generation when the description is too long
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="Lorem ipsum dolor sit amet, consectetur "
            "adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore "
            "magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco "
            "laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor "
            "in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla "
            "pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa "
            "qui officia deserunt mollit anim id est laborum.",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert (
            tqb.summary
            == "CVE-2020-12345 large-component: Lorem ipsum dolor sit amet, "
            "consectetur adipiscing elit, sed do eiusmod tempor incididunt ut "
            "labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud "
            "exercitation ullamco laboris nisi ut aliqui ... [deep-stream]"
        )

    @pytest.mark.parametrize(
        "cve_id,embargoed,major_incident_state,summary_prefix",
        [
            (None, False, Flaw.FlawMajorIncident.NOVALUE, ""),
            (
                "CVE-2000-1234",
                False,
                Flaw.FlawMajorIncident.MAJOR_INCIDENT_REQUESTED,
                "CVE-2000-1234 ",
            ),
            (None, True, Flaw.FlawMajorIncident.MAJOR_INCIDENT_REJECTED, "EMBARGOED "),
            (
                "CVE-2000-1234",
                True,
                Flaw.FlawMajorIncident.NOVALUE,
                "EMBARGOED CVE-2000-1234 ",
            ),
            (
                None,
                False,
                Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
                "[Major Incident] ",
            ),
            (
                "CVE-2000-1234",
                False,
                Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
                "[Major Incident] CVE-2000-1234 ",
            ),
            (
                None,
                True,
                Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
                "EMBARGOED [Major Incident] ",
            ),
            (
                "CVE-2000-1234",
                True,
                Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
                "EMBARGOED [Major Incident] CVE-2000-1234 ",
            ),
            (
                "CVE-2000-1234",
                False,
                Flaw.FlawMajorIncident.EXPLOITS_KEV_REQUESTED,
                "CVE-2000-1234 ",
            ),
            (None, True, Flaw.FlawMajorIncident.EXPLOITS_KEV_REJECTED, "EMBARGOED "),
            (
                None,
                False,
                Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
                "[Exploits (KEV)] ",
            ),
            (
                "CVE-2000-1234",
                False,
                Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
                "[Exploits (KEV)] CVE-2000-1234 ",
            ),
            (
                None,
                True,
                Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
                "EMBARGOED [Exploits (KEV)] ",
            ),
            (
                "CVE-2000-1234",
                True,
                Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
                "EMBARGOED [Exploits (KEV)] CVE-2000-1234 ",
            ),
            (None, False, Flaw.FlawMajorIncident.MINOR_INCIDENT_REQUESTED, ""),
            (None, False, Flaw.FlawMajorIncident.MINOR_INCIDENT_REJECTED, ""),
            (
                None,
                False,
                Flaw.FlawMajorIncident.MINOR_INCIDENT_APPROVED,
                "[Minor Incident] ",
            ),
        ],
    )
    def test_prefixes(self, cve_id, embargoed, major_incident_state, summary_prefix):
        """
        test tracker summary prefix generation
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id=cve_id,
            embargoed=embargoed,
            major_incident_state=major_incident_state,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert (
            tqb.summary
            == summary_prefix + "large-component: serious flaw [deep-stream]"
        )


class TestTrackerQueryBuilderDescription:
    """
    TrackerQueryBuilder description related test cases
    """

    def test_bugzilla_basic(self):
        """
        test Bugzilla basic tracker description generation
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(
            bts_name="bugzilla",
            name="special-module",
            private_trackers_allowed=True,
            ps_product=ps_product,
        )
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        print(tqb.description)
        assert tqb.description == (
            "special-module tracking bug for large-component.\n\n"
            "This bug is never intended to be made public, please put any public notes in the blocked bugs."
        )

    def test_bugzilla_embargoed(self):
        """
        test Bugzilla embargoed tracker description generation
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(
            bts_name="bugzilla",
            name="special-module",
            private_trackers_allowed=True,
            ps_product=ps_product,
        )
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=True,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert tqb.description == (
            "special-module tracking bug for large-component.\n\n"
            "This bug is never intended to be made public, please put any public notes in the blocked bugs.\n\n"
            "NOTE THIS ISSUE IS CURRENTLY EMBARGOED, DO NOT MAKE PUBLIC COMMITS OR COMMENTS ABOUT THIS ISSUE.\n\n"
            'WARNING: NOTICE THAT REMOVING THE "SECURITY" GROUP FROM THIS TRACKER MAY BREAK THE EMBARGO.'
        )

    def test_bugzilla_rhel(self):
        """
        test Bugzilla RHEL tracker description generation
        """
        ps_module = PsModuleFactory(bts_name="bugzilla", name="rhel-42")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert (
            "For the Enterprise Linux security issues handling process overview see:\n"
            "https://source.redhat.com/groups/public/product-security/content/product_security_wiki/eus_z_stream_and_security_bugs"
        ) in tqb.description

    @pytest.mark.parametrize("ps_component", ["xen", "kvm", "kernel-xen"])
    def test_bugzilla_virtualizaiton(self, ps_component):
        """
        test Bugzilla embargoed virtualization tracker description generation
        """
        ps_module = PsModuleFactory(bts_name="bugzilla")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(embargoed=True)
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component=ps_component,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert (
            "Information with regards to this bug is considered Red Hat Confidential "
            "until the embargo has lifted. Please post the patch only to the "
            "'rhkernel-team-list' and/or 'virt-devel' mailing lists for review and acks."
        ) in tqb.description

    def test_community(self):
        """
        test community tracker description generation
        """
        ps_product = PsProductFactory(business_unit="Community")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        affects = []

        flaw = FlawFactory(
            comment_zero="this is the community flaw description",
        )
        embargoed = flaw.embargoed

        affects.append(
            AffectFactory(
                flaw=flaw,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                resolution=Affect.AffectResolution.DELEGATED,
                ps_update_stream=ps_update_stream.name,
                ps_component="large-component",
                # created datetime defines the query result
                # ordering which is later reflected in description
                created_dt=datetime(2000, 1, 1, tzinfo=timezone.utc),
            )
        )

        tracker = TrackerFactory(
            affects=affects,
            embargoed=embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert tqb.description == (
            "Disclaimer: Community trackers are created by Red Hat Product Security team on a "
            "best effort basis. Package maintainers are required to ascertain if the flaw indeed "
            "affects their package, before starting the update process."
            "\n\nthis is the community flaw description"
        )

    def test_jira_basic(self):
        """
        test Jira basic tracker description generation
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(
            bts_name="jboss",
            name="special-module",
            private_trackers_allowed=True,
            ps_product=ps_product,
        )
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            bz_id="12345",
            cve_id="CVE-2020-12345",
            comment_zero="this flaw is very hard to fix",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert tqb.description == (
            "Security Tracking Issue\n\n"
            "Do not make this issue public.\n\n"
            "Flaw:\n"
            "-----\n\n"
            "serious flaw\n\n"
            "this flaw is very hard to fix\n\n"
            "~~~"
        )

    def test_jira_embargoed(self):
        """
        test Jira embargoed tracker description generation
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(
            bts_name="jboss",
            name="special-module",
            private_trackers_allowed=True,
            ps_product=ps_product,
        )
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            bz_id="12345",
            cve_id="CVE-2020-12345",
            comment_zero="this flaw is very hard to fix",
            embargoed=True,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert tqb.description == (
            "Security Tracking Issue\n\n"
            "Do not make this issue public.\n\n"
            "NOTE THIS ISSUE IS CURRENTLY EMBARGOED, DO NOT MAKE PUBLIC COMMITS OR COMMENTS ABOUT THIS ISSUE.\n\n"
            'WARNING: NOTICE THAT CHANGING THE SECURITY LEVEL FROM "SECURITY ISSUE" TO "RED HAT INTERNAL" MAY BREAK THE EMBARGO.\n\n'
            "Flaw:\n"
            "-----\n\n"
            "serious flaw\n\n"
            "this flaw is very hard to fix\n\n"
            "~~~"
        )

    @pytest.mark.parametrize("form_url", [None, "https://example.form.com"])
    def test_feedback_form(self, form_url):
        """
        test that tracker feedback form is included in the description if the env variable is set
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        with patch("apps.trackers.common.TRACKER_FEEDBACK_FORM_URL", form_url):
            tqb = TrackerQueryBuilder()
            tqb.instance = tracker

            if form_url is not None:
                assert form_url in tqb.description
            else:
                assert "feedback form" not in tqb.description

    @pytest.mark.parametrize("info_url", [None, "https://example.doc.com"])
    def test_vuln_mgmt_link(self, info_url):
        """
        test that the link to vunerability management documentation is included in the description
        if the env variable is set
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        with patch("apps.trackers.common.VULN_MGMT_INFO_URL", info_url):
            tqb = TrackerQueryBuilder()
            tqb.instance = tracker

            if info_url is not None:
                assert info_url in tqb.description
            else:
                assert (
                    "essential vulnerability management information"
                    not in tqb.description
                )

        # Test that community trackers do not show the link
        ps_product_community = PsProductFactory(business_unit="Community")
        ps_module_community = PsModuleFactory(
            bts_name="jboss", ps_product=ps_product_community
        )
        ps_update_stream_community = PsUpdateStreamFactory(
            ps_module=ps_module_community
        )
        flaw_community = FlawFactory()
        affect_community = AffectFactory(
            flaw=flaw_community,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream_community.name,
        )
        tracker_community = TrackerFactory(
            affects=[affect_community],
            embargoed=affect_community.flaw.embargoed,
            ps_update_stream=ps_update_stream_community.name,
            type=Tracker.TrackerType.JIRA,
        )

        with patch("apps.trackers.common.VULN_MGMT_INFO_URL", info_url):
            tqb_community = TrackerQueryBuilder()
            tqb_community.instance = tracker_community

            assert (
                "essential vulnerability management information"
                not in tqb_community.description
            )
            if info_url is not None:
                assert info_url not in tqb_community.description

    @pytest.mark.parametrize("osim_url", [None, "https://osim.example.com"])
    def test_osim_flaw_link(self, osim_url):
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )
        with patch("apps.trackers.common.OSIM_URL", osim_url):
            tqb = TrackerQueryBuilder()
            tqb.instance = tracker
            identifier = flaw.cve_id or flaw.uuid
            if osim_url is not None:
                assert tqb.osim_flaw_links == [
                    (f"{osim_url}/flaws/{flaw.uuid}", f"OSIM flaw {identifier}")
                ]
            else:
                assert tqb.osim_flaw_links == []

    def test_osim_flaw_link_uuid_fallback(self):
        """
        test the OSIM flaw link uses the flaw uuid when the flaw has no CVE
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(cve_id=None)
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )
        # make sure the fallback is really exercised
        assert not flaw.cve_id
        with patch("apps.trackers.common.OSIM_URL", "https://osim.example.com"):
            tqb = TrackerQueryBuilder()
            tqb.instance = tracker
            assert tqb.osim_flaw_links == [
                (
                    f"https://osim.example.com/flaws/{flaw.uuid}",
                    f"OSIM flaw {flaw.uuid}",
                )
            ]

    def test_osim_flaw_link_community(self):
        """
        test community trackers do not show the OSIM flaw link
        """
        ps_product_community = PsProductFactory(business_unit="Community")
        ps_module_community = PsModuleFactory(
            bts_name="jboss", ps_product=ps_product_community
        )
        ps_update_stream_community = PsUpdateStreamFactory(
            ps_module=ps_module_community
        )
        flaw_community = FlawFactory()
        affect_community = AffectFactory(
            flaw=flaw_community,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream_community.name,
        )
        tracker_community = TrackerFactory(
            affects=[affect_community],
            embargoed=affect_community.flaw.embargoed,
            ps_update_stream=ps_update_stream_community.name,
            type=Tracker.TrackerType.JIRA,
        )
        with patch("apps.trackers.common.OSIM_URL", "https://osim.example.com"):
            tqb_community = TrackerQueryBuilder()
            tqb_community.instance = tracker_community
            assert tqb_community.osim_flaw_links == []

    def test_osim_flaw_link_multi_flaw(self):
        """
        test every flaw gets one OSIM link and a flaw is never linked twice
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw1 = FlawFactory(embargoed=False)
        flaw2 = FlawFactory(embargoed=False)
        affect1 = AffectFactory(
            flaw=flaw1,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="kernel",
        )
        affect2 = AffectFactory(
            flaw=flaw2,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="kernel",
        )
        tracker = TrackerFactory(
            affects=[affect1, affect2],
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )
        with patch("apps.trackers.common.OSIM_URL", "https://osim.example.com"):
            tqb = TrackerQueryBuilder()
            tqb.instance = tracker
            links = tqb.osim_flaw_links
            assert len(links) == 2
            for flaw in (flaw1, flaw2):
                identifier = flaw.cve_id or flaw.uuid
                assert (
                    f"https://osim.example.com/flaws/{flaw.uuid}",
                    f"OSIM flaw {identifier}",
                ) in links

    def test_triage(self):
        """
        test triage tracker description generation
        """
        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )

        tqb = TrackerQueryBuilder()
        tqb.instance = tracker

        assert "preliminary notification" not in tqb.description
        assert "triage" not in tqb.description
        assert "Triage" not in tqb.description

    def test_jira_manifest_missing(self):
        """
        test that no manifest section is rendered when the affect has no manifest metadata
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(bts_name="jboss", ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
            assist_meta={
                "osv_status": "no_match",
                "osv_range_used": None,
                "osv_version_checked": None,
            },
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        tqb = TrackerQueryBuilder()
        tqb.instance = tracker
        assert "manifest" not in tqb.description.lower()

    def test_jira_manifest_present(self):
        """
        test that the manifest reference is rendered together with
        its provenance when the affect has manifest metadata
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(bts_name="jboss", ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
            # placeholder payload - replace once the real shape is confirmed
            assist_meta={
                "manifest_evidence": {
                    "manifest_url": "https://example.com/manifest/abc",
                },
            },
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        tqb = TrackerQueryBuilder()
        tqb.instance = tracker
        description = tqb.description
        assert (
            "Manifest for large-component (deep-stream): https://example.com/manifest/abc"
            in description
        )

    def test_community_manifest_hidden(self):
        """
        test that the manifest reference is not rendered for community trackers
        """
        ps_product = PsProductFactory(business_unit="Community")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(
            comment_zero="this is the community flaw description",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
            assist_meta={
                "manifest_evidence": {
                    "manifest_url": "https://example.com/manifest/abc",
                },
            },
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        tqb = TrackerQueryBuilder()
        tqb.instance = tracker
        assert "https://example.com/manifest/abc" not in tqb.description

    def test_bugzilla_manifest_present(self):
        """
        test that the manifest reference is rendered in the Bugzilla tracker description
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(bts_name="bugzilla", ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
            assist_meta={
                "manifest_evidence": {
                    "manifest_url": "https://example.com/manifest/abc",
                },
            },
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        tqb = TrackerQueryBuilder()
        tqb.instance = tracker
        assert tracker.type == Tracker.TrackerType.BUGZILLA
        assert (
            "Manifest for large-component (deep-stream): https://example.com/manifest/abc"
            in tqb.description
        )

    @pytest.mark.parametrize(
        "assist_meta",
        [
            "a string",
            ["a", "list"],
            {"manifest_evidence": "a string"},
            {"manifest_evidence": ["a", "list"]},
            {"manifest_evidence": {"manifest_url": 123}},
        ],
    )
    def test_jira_manifest_malformed(self, assist_meta):
        """
        test that malformed assist_meta values do not break the description and render no manifest section
        """
        ps_product = PsProductFactory(business_unit="Engineering")
        ps_module = PsModuleFactory(bts_name="jboss", ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(
            name="deep-stream", ps_module=ps_module
        )
        flaw = FlawFactory(
            cve_id="CVE-2020-12345",
            embargoed=False,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            title="serious flaw",
        )
        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_component="large-component",
            assist_meta=assist_meta,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=affect.flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        tqb = TrackerQueryBuilder()
        tqb.instance = tracker
        assert "manifest" not in tqb.description.lower()


class TestTrackerQueryBuilderOsimTaskKeys:
    """
    test the collection of OSIM task keys to be issue linked with the tracker
    """

    def build_querybuilder(self, *task_keys):
        """
        helper creating a TrackerQueryBuilder for use in tests. A singular TrackerFactory
        is assigned to it, and that Tracker has a list of Affects where each Affect is
        associated with one OSIM task key.
        """
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affects = []
        for task_key in task_keys:
            flaw = FlawFactory(embargoed=False, task_key=task_key)
            affects.append(
                AffectFactory(
                    flaw=flaw,
                    affectedness=Affect.AffectAffectedness.AFFECTED,
                    resolution=Affect.AffectResolution.DELEGATED,
                    ps_update_stream=ps_update_stream.name,
                    ps_component="kernel",
                )
            )

        tqb = TrackerQueryBuilder()
        tqb.instance = TrackerFactory(
            affects=affects,
            embargoed=False,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )
        return tqb

    def test_single_flaw(self):
        """
        test that the task key of the only flaw is collected
        """
        assert self.build_querybuilder("OSIM-62926").osim_task_keys == ["OSIM-62926"]

    def test_multiple_flaws(self):
        """
        test that the task keys of all the flaws are collected and sorted
        """
        tqb = self.build_querybuilder("OSIM-62927", "OSIM-62926")

        assert tqb.osim_task_keys == ["OSIM-62926", "OSIM-62927"]

    def test_empty_task_key(self):
        """
        test that a flaw with no task key is skipped
        """
        tqb = self.build_querybuilder("OSIM-62926", "")

        assert tqb.osim_task_keys == ["OSIM-62926"]

    def test_duplicate_task_keys(self):
        """
        test that flaws sharing a task key result in a single key
        """
        tqb = self.build_querybuilder("OSIM-62926", "OSIM-62926")

        assert tqb.osim_task_keys == ["OSIM-62926"]

    def test_no_task_keys(self):
        """
        test that flaws without OSIM tasks result in no keys
        """
        assert self.build_querybuilder("", "").osim_task_keys == []


class TestTrackerQueryBuilderSLO:
    """
    TrackerQueryBuilder deadline/duedate and related stuff test cases
    """

    @pytest.mark.parametrize(
        "impact,under_slo",
        [
            (Impact.LOW, False),
            (Impact.MODERATE, False),
            (Impact.IMPORTANT, True),
            (Impact.CRITICAL, True),
        ],
    )
    def test_explicit_duedate(
        self,
        clean_policies,
        setup_vulnerability_issue_type_fields,
        impact,
        under_slo,
    ):
        """
        test that every tracker gets a deadline/duedate
        even if the value was empty because of no SLO
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=impact,
            reported_dt=datetime(2020, 1, 1, tzinfo=timezone.utc),
            source="REDHAT",
        )

        # Bugzilla tracker context
        ps_module1 = PsModuleFactory(
            bts_key="BZPROJECT",
            bts_name="bugzilla",
        )
        ps_update_stream1 = PsUpdateStreamFactory(ps_module=ps_module1)
        affect1 = AffectFactory(
            flaw=flaw,
            impact=Impact.NOVALUE,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream1.name,
        )
        tracker1 = TrackerFactory(
            affects=[affect1],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream1.name,
            type=Tracker.TrackerType.BUGZILLA,
        )

        # Jira tracker context
        ps_module2 = PsModuleFactory(
            bts_key="FOOPROJECT",
            bts_name="jboss",
            private_trackers_allowed=False,
        )
        ps_update_stream2 = PsUpdateStreamFactory(ps_module=ps_module2)
        affect2 = AffectFactory(
            flaw=flaw,
            impact=Impact.NOVALUE,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream2.name,
        )
        tracker2 = TrackerFactory(
            affects=[affect2],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream2.name,
            type=Tracker.TrackerType.JIRA,
        )

        target_start_id = "customfield_10022"
        JiraProjectFields(
            project_key=ps_module2.bts_key,
            field_id=target_start_id,
            field_name="Target start",
        ).save()

        # simplified impact policies effective today
        slo_file = """
---
name: Critical
description: SLO policy applied to critical impact
conditions:
  affect:
    - aggregated impact is critical
slo:
  duration: 7
  start:
    latest:
      flaw:
        - unembargo date
  type: calendar days
---
name: Important
description: SLO policy applied to important impact
conditions:
  affect:
    - aggregated impact is important
slo:
  duration: 21
  start:
    latest:
      flaw:
        - unembargo date
  type: calendar days
"""

        load_policies(SLOPolicy, slo_file)

        # check that the SLO fields are always in the query
        # but has a non-empty value only when SLO is applied

        query = TrackerBugzillaQueryBuilder(tracker1).query
        assert "deadline" in query
        assert bool(query["deadline"]) is under_slo

        query = TrackerJiraQueryBuilder(tracker2).query
        assert "duedate" in query["fields"]
        assert bool(query["fields"]["duedate"]) is under_slo
        assert target_start_id in query["fields"]
        assert bool(query["fields"][target_start_id]) is under_slo


class TestTrackerQueryBuilderSLA:
    """
    TrackerQueryBuilder SLA Date and related stuff test cases
    """

    @pytest.mark.parametrize(
        "impact,under_sla",
        [
            (Impact.LOW, False),
            (Impact.MODERATE, False),
            (Impact.IMPORTANT, True),
            (Impact.CRITICAL, True),
        ],
    )
    def test_explicit_duedate(
        self,
        clean_policies,
        setup_sample_external_resources,
        setup_vulnerability_issue_type_fields,
        impact,
        under_sla,
    ):
        """
        test that every tracker gets a deadline/duedate
        even if the value was empty because of no SLA
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=impact,
            reported_dt=datetime(2020, 1, 1, tzinfo=timezone.utc),
            source="REDHAT",
        )

        # Jira tracker context
        ps_module = PsModuleFactory(
            bts_key="RHEL",
            bts_name="jboss",
            private_trackers_allowed=False,
        )
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            flaw=flaw,
            impact=Impact.NOVALUE,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        # simplified impact policies effective today
        sla_file = """
---
name: Critical
description: SLA policy applied to critical impact
conditions:
  affect:
    - aggregated impact is critical
sla:
  duration: 7
  start:
    latest:
      flaw:
        - unembargo date
  type: calendar days
---
name: Important
description: SLA policy applied to important impact
conditions:
  affect:
    - aggregated impact is important
sla:
  duration: 21
  start:
    latest:
      flaw:
        - unembargo date
  type: calendar days
"""

        load_policies(SLAPolicy, sla_file)

        # check that the SLA fields are always in the query
        # but has a non-empty value only when SLA is applied

        query = TrackerJiraQueryBuilder(tracker).query
        assert "customfield_12326740" in query["fields"]
        assert bool(query["fields"]["customfield_12326740"]) is under_sla

    @pytest.mark.parametrize(
        "impact",
        [Impact.LOW, Impact.MODERATE, Impact.IMPORTANT, Impact.CRITICAL],
    )
    def test_explicit_when_sla_field_missing(
        self,
        clean_policies,
        setup_sample_external_resources,
        setup_vulnerability_issue_type_fields,
        impact,
    ):
        """
        test that fails to create a tracker
        because of missing SLA Date field
        """
        flaw = FlawFactory(
            embargoed=False,
            impact=impact,
            reported_dt=datetime(2020, 1, 1, tzinfo=timezone.utc),
            source="REDHAT",
        )

        # Jira tracker context
        ps_module = PsModuleFactory(
            bts_key="RHEL",
            bts_name="jboss",
            private_trackers_allowed=False,
        )
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            flaw=flaw,
            impact=Impact.NOVALUE,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
        )
        tracker = TrackerFactory(
            affects=[affect],
            embargoed=flaw.embargoed,
            ps_update_stream=ps_update_stream.name,
            type=Tracker.TrackerType.JIRA,
        )

        # simplified impact policies effective today
        sla_file = """
---
name: Critical
description: SLA policy applied to critical impact
conditions:
  affect:
    - aggregated impact is critical
sla:
  duration: 7
  start:
    latest:
      flaw:
        - unembargo date
  type: calendar days
---
name: Important
description: SLA policy applied to important impact
conditions:
  affect:
    - aggregated impact is important
sla:
  duration: 21
  start:
    latest:
      flaw:
        - unembargo date
  type: calendar days
"""

        load_policies(SLAPolicy, sla_file)

        # check that the SLA fields are always in the query
        # but has a non-empty value only when SLA is applied

        with patch(
            "apps.trackers.jira.query.JiraProjectFields.objects.filter"
        ) as mock_filter:
            mock_filter.return_value.count.return_value = 0
            mock_filter.return_value.first.return_value = None
            with pytest.raises(MissingVulnerabilityIssueFieldError) as exc:
                TrackerJiraQueryBuilder(tracker).query

            assert "SLA Date" in str(exc.value)
