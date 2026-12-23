import pytest
from django.core.exceptions import ValidationError

from osidb.models import Affect, Flaw, FlawCVSS, Impact, Tracker
from osidb.models.ps_constants import UbiPackage
from osidb.tests.factories import (
    AffectCVSSFactory,
    AffectFactory,
    FlawCVSSFactory,
    FlawFactory,
    PsModuleFactory,
    PsProductFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
    default_rpm_purl_for_ps_component,
)

pytestmark = pytest.mark.unit


class TestAffect:
    @pytest.mark.enable_signals
    def test_deferred_flaw_save_restores_signal_on_failure(self, monkeypatch):
        """Restore the affect signal even when a deferred batch fails."""
        flaw = FlawFactory(task_key="OSIDB-5866")
        affect = AffectFactory(flaw=flaw)
        calls = []
        original = type(flaw).classify

        def classify(instance):
            """Record classification calls for the affected flaw."""
            if instance.pk == flaw.pk:
                calls.append(instance.pk)
            return original(instance)

        monkeypatch.setattr(type(flaw), "classify", classify)
        with pytest.raises(RuntimeError):
            with affect.defer_flaw_save():
                affect.save()
                raise RuntimeError("interrupted batch")
        assert calls == []
        affect.save()
        assert calls == [flaw.pk]

    @pytest.mark.parametrize(
        "affectedness,resolution,is_resolved",
        [
            (Affect.AffectAffectedness.NEW, Affect.AffectResolution.NOVALUE, False),
            (
                Affect.AffectAffectedness.AFFECTED,
                Affect.AffectResolution.DELEGATED,
                True,
            ),
            (Affect.AffectAffectedness.NEW, Affect.AffectResolution.WONTFIX, True),
            (Affect.AffectAffectedness.AFFECTED, Affect.AffectResolution.WONTFIX, True),
        ],
    )
    @pytest.mark.parametrize(
        # Second set of values to use for when updating the affectedness/resolution,
        # so that the possible combinations are tested
        "affectedness_2,resolution_2,is_resolved_2",
        [
            (Affect.AffectAffectedness.NEW, Affect.AffectResolution.NOVALUE, False),
            (
                Affect.AffectAffectedness.AFFECTED,
                Affect.AffectResolution.DELEGATED,
                True,
            ),
            (Affect.AffectAffectedness.NEW, Affect.AffectResolution.WONTFIX, True),
            (Affect.AffectAffectedness.AFFECTED, Affect.AffectResolution.WONTFIX, True),
        ],
    )
    def test_resolved_dt_auto_update(
        self,
        affectedness,
        resolution,
        is_resolved,
        affectedness_2,
        resolution_2,
        is_resolved_2,
    ):
        """
        test resolve_dt is null when an affect is unresolved and is
        automatically updated when first entered in a resolved state
        """
        flaw = FlawFactory(impact=Impact.MODERATE)

        # Check factory behavior
        affect = AffectFactory(
            flaw=flaw,
            affectedness=affectedness,
            resolution=resolution,
        )
        assert affect.is_resolved == is_resolved
        assert affect.resolved_dt or not is_resolved

        ps_update_stream = PsUpdateStreamFactory(name="test-stream")

        # Check creation behavior
        affect = Affect(
            impact=Impact.MODERATE,
            flaw=flaw,
            affectedness=affectedness,
            resolution=resolution,
            ps_component="component-10",
            ps_update_stream=ps_update_stream.name,
            purl=default_rpm_purl_for_ps_component("component-10"),
            acl_read=flaw.acl_read,
            acl_write=flaw.acl_write,
        )
        affect.save()
        assert affect.is_resolved == is_resolved
        assert affect.resolved_dt or not is_resolved

        # Check update behavior
        affect.affectedness = affectedness_2
        affect.resolution = resolution_2
        affect.save()
        assert affect.is_resolved == is_resolved_2
        assert affect.resolved_dt or not is_resolved_2

    @pytest.mark.parametrize(
        "purl,ps_component",
        [
            ("pkg:rpm/redhat/php@7.2?arch=src&rpmmod=php:7.2", "php:7.2/php"),
            ("pkg:rpm/redhat/squid@4?arch=src&rpmmod=squid:4", "squid:4/squid"),
            (
                "pkg:rpm/redhat/gstreamer1-plugins-good@flatpak?arch=src&rpmmod=libreoffice:flatpak",
                "libreoffice:flatpak/gstreamer1-plugins-good",
            ),
            ("pkg:rpm/redhat/redis@6?arch=src&rpmmod=redis:6", "redis:6/redis"),
            (
                "pkg:rpm/redhat/ghostscript@flatpak?arch=src&rpmmod=gimp:flatpak",
                "gimp:flatpak/ghostscript",
            ),
            ("pkg:rpm/redhat/idm@DL1?arch=src&rpmmod=idm:DL1", "idm:DL1/idm"),
            (
                "pkg:rpm/redhat/nginx@1.14.1-9.module+el8.0.0+4108+cba21616?arch=x86_64&rpmmod=mainstream",
                "mainstream/nginx",
            ),
            (
                "pkg:oci/example-component?repository_url=registry.example.io/namespace/example-component",
                "namespace/example-component",
            ),
        ],
    )
    def test_ps_component_from_purl(self, purl, ps_component):
        affect = AffectFactory(purl=purl, ps_component="")

        assert affect.ps_component == ps_component

    def test_labels_field_default(self):
        """Test that the labels field defaults to an empty list"""
        affect = AffectFactory()
        assert affect.labels == []

    @pytest.mark.enable_signals
    def test_labels_field_auto_populated(self):
        """Test that the labels field is automatically populated when saving an affect"""
        from osidb.models import ProductFamilyLabelDefinition

        ps_module = PsModuleFactory()
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)

        ProductFamilyLabelDefinition.objects.create(
            name="test-auto-label",
            ps_modules=[ps_module.name],
            ps_components=["test-component"],
        )

        # Create an affect - the signal should automatically populate labels
        affect = AffectFactory(
            ps_update_stream=ps_update_stream.name,
            ps_module=ps_module.name,
            ps_component="test-component",
        )
        affect.save()

        # Check that the label was automatically added to the labels field
        assert "test-auto-label" in affect.labels

    def test_delete_affect_with_open_tracker(self):
        """Test that an affect with a non closed tracker can't be deleted"""
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(embargoed=False)

        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_module=ps_module.name,
            ps_component="test-component",
        )

        tracker = TrackerFactory(
            embargoed=False,
            affects=[affect],
            type=Tracker.TrackerType.JIRA,
            external_system_id="OSIDB-1234",
            ps_update_stream=ps_update_stream.name,
            status="Open",
        )

        # Trying to delete the affect without first closing the Tracker should raise an error
        with pytest.raises(ValidationError):
            affect.delete()

        tracker.status = "Closed"
        tracker.save()

        # Tracker is closed, should not raise an error
        affect.delete()

    def test_delete_affect_without_tracker(self):
        """Test that an affect without a tracker can be deleted"""
        ps_module = PsModuleFactory(bts_name="jboss")
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory(embargoed=False)

        affect = AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            ps_update_stream=ps_update_stream.name,
            ps_module=ps_module.name,
            ps_component="test-component",
        )
        affect.delete()

    def test_validate_purl_existence(self):
        """
        Test that non-community, non-services products require a PURL
        """
        ps_product = PsProductFactory(business_unit="RHEL")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()

        affect = Affect(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            ps_component="example",
            acl_read=flaw.acl_read,
            acl_write=flaw.acl_write,
        )

        with pytest.raises(ValidationError) as exc_info:
            affect.save()

        assert "is missing a PURL." in str(exc_info.value)
        assert str(affect.uuid) in str(exc_info.value)

    def test_team_set_from_ps_product(self):
        """Test that an affect gets the team of its PS product when saved"""
        ps_product = PsProductFactory(team="team-A")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            flaw=FlawFactory(),
            ps_update_stream=ps_update_stream.name,
            ps_component="example",
        )
        assert affect.team == "team-A"

    def test_team_empty_when_product_has_no_team(self):
        """Test that the affect team is empty when the PS product has no team"""
        ps_product = PsProductFactory(team="")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        affect = AffectFactory(
            flaw=FlawFactory(),
            ps_update_stream=ps_update_stream.name,
            ps_component="example",
        )
        assert affect.team == ""

    def test_team_updated_on_stream_change(self):
        """Test that the affect team is updated when the affect moves to a
        stream of a different PS product.
        """
        old_module = PsModuleFactory(ps_product=PsProductFactory(team="team-A"))
        old_stream = PsUpdateStreamFactory(ps_module=old_module)
        new_module = PsModuleFactory(ps_product=PsProductFactory(team="team-B"))
        new_stream = PsUpdateStreamFactory(ps_module=new_module)
        affect = AffectFactory(
            flaw=FlawFactory(),
            ps_update_stream=old_stream.name,
            ps_component="example",
        )
        assert affect.team == "team-A"
        affect.ps_update_stream = new_stream.name
        affect.save()
        affect.refresh_from_db()
        assert affect.team == "team-B"

    def test_team_saved_on_partial_save(self):
        """
        Test that the affect team is persisted when a partial save
        changes the update stream.
        """
        old_module = PsModuleFactory(ps_product=PsProductFactory(team="team-A"))
        old_stream = PsUpdateStreamFactory(ps_module=old_module)
        new_module = PsModuleFactory(ps_product=PsProductFactory(team="team-B"))
        new_stream = PsUpdateStreamFactory(ps_module=new_module)
        affect = AffectFactory(
            flaw=FlawFactory(),
            ps_update_stream=old_stream.name,
            ps_component="example",
        )
        affect.ps_update_stream = new_stream.name
        affect.save(update_fields=["ps_update_stream"])
        affect.refresh_from_db()
        assert affect.team == "team-B"

    def test_validate_purl_existence_skipped_for_community_product(self):
        """
        Test that PURLs are not required for community affects.
        """
        ps_product = PsProductFactory(business_unit="Community")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()

        affect = Affect(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            ps_component="example",
            acl_read=flaw.acl_read,
            acl_write=flaw.acl_write,
        )

        affect.save()

    def test_validate_purl_existence_skipped_for_services_product(self):
        """
        Test that PURLs are not required for service affects.
        """
        ps_product = PsProductFactory(label="services")
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()

        affect = Affect(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            ps_component="example",
            acl_read=flaw.acl_read,
            acl_write=flaw.acl_write,
        )

        affect.save()

    def test_validate_cvss_not_affected_fails_with_cvss(self):
        """Test that NOTAFFECTED affects with CVSS scores fail validation"""
        affect = AffectFactory(affectedness=Affect.AffectAffectedness.NOTAFFECTED)
        AffectCVSSFactory(affect=affect)

        with pytest.raises(ValidationError) as exc_info:
            affect.save()
        assert "is set as NOTAFFECTED but has CVSS scores associated" in str(
            exc_info.value
        )

    def test_validate_delegated_below_stream_impact(self):
        """A new AFFECTED:DELEGATED affect below the stream's threshold is rejected."""
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.CRITICAL,
        )
        flaw = FlawFactory(
            impact=Impact.IMPORTANT,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
        )
        with pytest.raises(ValidationError) as exc_info:
            AffectFactory(
                flaw=flaw,
                ps_update_stream=ps_update_stream.name,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                resolution=Affect.AffectResolution.DELEGATED,
                impact=Impact.IMPORTANT,
            )
        assert "below the minimum impact" in str(exc_info.value)
        assert "CRITICAL" in str(exc_info.value)

    def test_validate_existing_delegated_below_stream_impact(self):
        """
        An existing AFFECTED:DELEGATED affect that ends up below the threshold
        after the stream's minimum impact is raised gets a non-blocking alert
        assigned instead of being hard-rejected on subsequent saves.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact="",
        )
        flaw = FlawFactory(
            impact=Impact.CRITICAL,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
        )
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=Impact.IMPORTANT,
        )

        # the stream raises its minimum impact above the existing affect's impact
        ps_update_stream.impact = Impact.CRITICAL
        ps_update_stream.save()

        # re-saving the existing affect must not raise ...
        affect.save()

        # ... but records an alert prompting migration of its resolution
        assert affect.valid_alerts.filter(
            name="affect_delegated_below_stream_impact"
        ).exists()

    def test_validate_transition_to_delegated_below_stream_impact(self):
        """
        An existing below-threshold affect newly transitioned into
        AFFECTED:DELEGATED is hard-rejected, not exempted.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.CRITICAL,
        )
        flaw = FlawFactory(
            impact=Impact.IMPORTANT,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
        )
        # created below the threshold but not delegated, so it is allowed
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DEFER,
            impact=Impact.IMPORTANT,
        )

        # transitioning it into DELEGATED below the threshold must be rejected
        affect.resolution = Affect.AffectResolution.DELEGATED
        with pytest.raises(ValidationError) as exc_info:
            affect.save()
        assert "below the minimum impact" in str(exc_info.value)
        assert "CRITICAL" in str(exc_info.value)

    def test_validate_delegated_impact_lowered_below_stream_impact(self):
        """
        An already AFFECTED:DELEGATED affect whose impact is lowered below the
        threshold only gets an alert, as it may already have a tracker filed.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.IMPORTANT,
        )
        flaw = FlawFactory(
            impact=Impact.CRITICAL,
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
        )
        # created delegated above the threshold, so it is allowed
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=Impact.CRITICAL,
        )

        # lowering the impact below the threshold must not raise ...
        affect.impact = Impact.LOW
        affect.save()

        # ... but records an alert prompting migration of its resolution
        assert affect.valid_alerts.filter(
            name="affect_delegated_below_stream_impact"
        ).exists()

    @pytest.mark.parametrize("impact", [Impact.IMPORTANT, Impact.CRITICAL])
    def test_validate_delegated_at_or_above_stream_impact(self, impact):
        """AFFECTED:DELEGATED at or above the stream's impact threshold passes."""
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.IMPORTANT,
        )
        flaw = FlawFactory(impact=Impact.CRITICAL)
        # should not raise
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=impact,
        )
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    def test_validate_delegated_no_stream_impact(self):
        """AFFECTED:DELEGATED passes when the stream has no impact threshold."""
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact="",
        )
        flaw = FlawFactory(impact=Impact.LOW)
        # should not raise - without a threshold the standard rules apply
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=Impact.LOW,
        )
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    @pytest.mark.parametrize(
        "flaw_impact,affect_impact",
        [
            # affect impact override below the threshold
            (Impact.CRITICAL, Impact.LOW),
            (Impact.CRITICAL, Impact.MODERATE),
            (Impact.CRITICAL, Impact.IMPORTANT),
            # no override: the aggregated impact falls back to the flaw impact
            (Impact.MODERATE, ""),
        ],
    )
    def test_validate_delegated_below_stream_impact_kev_mi(
        self, state, flaw_impact, affect_impact
    ):
        """
        A new AFFECTED:DELEGATED affect below the stream's threshold is accepted
        when the flaw is an approved KEV or major incident.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.CRITICAL,
        )
        flaw = FlawFactory(impact=flaw_impact, major_incident_state=state)
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=affect_impact,
        )
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.MINOR_INCIDENT_APPROVED,
            Flaw.FlawMajorIncident.EXPLOITS_KEV_REQUESTED,
            Flaw.FlawMajorIncident.EXPLOITS_KEV_REJECTED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_REQUESTED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_REJECTED,
        ],
    )
    def test_validate_delegated_below_stream_impact_non_approved(self, state):
        """Non-approved KEV/MI states do not bypass the stream impact threshold."""
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.CRITICAL,
        )
        flaw = FlawFactory(impact=Impact.IMPORTANT, major_incident_state=state)
        with pytest.raises(ValidationError) as exc_info:
            AffectFactory(
                flaw=flaw,
                ps_update_stream=ps_update_stream.name,
                affectedness=Affect.AffectAffectedness.AFFECTED,
                resolution=Affect.AffectResolution.DELEGATED,
                impact=Impact.IMPORTANT,
            )
        assert "below the minimum impact" in str(exc_info.value)
        assert "CRITICAL" in str(exc_info.value)

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    def test_validate_transition_to_delegated_below_stream_impact_kev_mi(self, state):
        """
        An existing below-threshold affect newly transitioned into
        AFFECTED:DELEGATED is accepted for approved KEV and major incidents.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.CRITICAL,
        )
        flaw = FlawFactory(impact=Impact.IMPORTANT, major_incident_state=state)
        # created below the threshold but not delegated, so it is allowed
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DEFER,
            impact=Impact.IMPORTANT,
        )

        # transitioning it into DELEGATED below the threshold is allowed for KEV/MI
        affect.resolution = Affect.AffectResolution.DELEGATED
        affect.save()
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    def test_validate_existing_delegated_below_stream_impact_kev_mi_no_alert(
        self, state
    ):
        """
        An existing AFFECTED:DELEGATED affect that ends up below the threshold
        does not get the migration alert when the flaw is an approved KEV
        or major incident.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact="",
        )
        flaw = FlawFactory(impact=Impact.CRITICAL, major_incident_state=state)
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=Impact.IMPORTANT,
        )

        # the stream raises its minimum impact above the existing affect's impact
        ps_update_stream.impact = Impact.CRITICAL
        ps_update_stream.save()

        affect.save()
        assert not affect.valid_alerts.filter(
            name="affect_delegated_below_stream_impact"
        ).exists()

    def test_validate_delegated_below_stream_impact_exemption_lost(self):
        """
        An existing below-threshold AFFECTED:DELEGATED affect gets the migration
        alert once the KEV/MI approval is revoked.
        """
        ps_module = PsModuleFactory(ps_product=PsProductFactory(business_unit="RHEL"))
        ps_update_stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            impact=Impact.CRITICAL,
        )
        flaw = FlawFactory(
            impact=Impact.CRITICAL,
            major_incident_state=Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        )
        # created below the threshold under the KEV/MI exemption, so it is allowed
        affect = AffectFactory(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            impact=Impact.IMPORTANT,
        )

        # revoke the major incident approval
        flaw.major_incident_state = Flaw.FlawMajorIncident.MAJOR_INCIDENT_REJECTED
        flaw.save()

        # re-saving the affect must not raise ...
        affect.save()

        # ... but records an alert prompting migration of its resolution
        assert affect.valid_alerts.filter(
            name="affect_delegated_below_stream_impact"
        ).exists()

    @pytest.mark.parametrize(
        "purl",
        [
            ("pkg:rpm/redhat/firefox"),
            ("pkg:rpm/redhat/firefox@1.2"),
            ("pkg:rpm/redhat/firefox?arch=src"),
            ("pkg:rpm/redhat/firefox?repository_url=hack.me"),
        ],
    )
    @pytest.mark.parametrize(
        "ps_component,should_raise",
        [
            ("", False),
            ("firefox", False),
            ("thunderbird", True),
            ("firefoxes", True),
            ("hack.me", True),
        ],
    )
    def test_validate_purl_and_ps_component(self, purl, ps_component, should_raise):
        """Test that ps_component can't mismatch purl parsed component"""
        ps_product = PsProductFactory()
        ps_module = PsModuleFactory(ps_product=ps_product)
        ps_update_stream = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()

        affect = Affect(
            flaw=flaw,
            ps_update_stream=ps_update_stream.name,
            ps_component=ps_component,
            purl=purl,
            acl_read=flaw.acl_read,
            acl_write=flaw.acl_write,
        )
        if should_raise:
            with pytest.raises(ValidationError) as exc_info:
                affect.save()
            assert "does not match user-provided ps_component" in str(exc_info.value)
            assert str(affect.uuid) in str(exc_info.value)
        else:
            affect.save()


@pytest.mark.enable_signals
class TestAutoResolve:
    # ── unknown stream / no module ───────────────────────────────────────────

    def test_unknown_stream_sets_new_novalue(self):
        flaw = FlawFactory(impact=Impact.IMPORTANT)
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream="does-not-exist",
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.NEW
        assert affect.resolution == Affect.AffectResolution.NOVALUE
        assert "not found in product definitions" in affect.affectedness_explanation
        assert "does-not-exist" in affect.affectedness_explanation

    def test_stream_without_module_sets_new_novalue(self, ps_update_stream_no_module):
        flaw = FlawFactory(impact=Impact.IMPORTANT)
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=ps_update_stream_no_module.name,
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.NEW
        assert affect.resolution == Affect.AffectResolution.NOVALUE
        assert "has no associated PS module" in affect.affectedness_explanation

    # ── AFFECTED/OOSS ────────────────────────────────────────────────────────

    @pytest.mark.parametrize("impact", [Impact.LOW, Impact.MODERATE])
    def test_ooss_low_moderate_impact_stream_not_moderate(
        self, impact, ps_stream_not_moderate
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=impact),
            ps_update_stream=ps_stream_not_moderate.name,
            impact=impact,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.OOSS
        assert "not in full support scope" in affect.affectedness_explanation
        assert "Out of Support Scope" in affect.affectedness_explanation

    @pytest.mark.parametrize("impact", [Impact.IMPORTANT, Impact.CRITICAL])
    def test_no_ooss_for_high_impact(self, impact, ps_stream_with_default):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=impact),
            ps_update_stream=ps_stream_with_default.name,
            impact=impact,
        )
        affect.auto_resolve()
        assert affect.resolution != Affect.AffectResolution.OOSS

    def test_no_ooss_community_stream_is_default(
        self, community_ps_stream_default_only
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=community_ps_stream_default_only.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution != Affect.AffectResolution.OOSS

    def test_ooss_community_stream_neither_default_nor_moderate(
        self, community_ps_stream_not_moderate
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=community_ps_stream_not_moderate.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.OOSS

    # ── AFFECTED/WONTFIX ─────────────────────────────────────────────────────

    @pytest.mark.parametrize("impact", [Impact.IMPORTANT, Impact.CRITICAL])
    def test_wontfix_high_impact_no_default_streams(
        self, impact, ps_stream_moderate_no_default
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=impact),
            ps_update_stream=ps_stream_moderate_no_default.name,
            impact=impact,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.WONTFIX
        assert "No tracker streams are defined" in affect.affectedness_explanation
        assert "WONTFIX" in affect.affectedness_explanation

    def test_wontfix_low_impact_no_moderate_or_unacked_streams(
        self, ps_stream_moderate_no_tracker_streams
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=ps_stream_moderate_no_tracker_streams.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.WONTFIX

    def test_no_wontfix_important_impact_has_default_streams(
        self, ps_stream_with_default
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.IMPORTANT),
            ps_update_stream=ps_stream_with_default.name,
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        assert affect.resolution != Affect.AffectResolution.WONTFIX

    # ── AFFECTED/DEFER ───────────────────────────────────────────────────────

    def test_defer_low_impact_non_community(self, ps_stream_with_moderate_tracker):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=ps_stream_with_moderate_tracker.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER
        assert "Impact is LOW" in affect.affectedness_explanation
        assert (
            "do not file trackers for LOW severity" in affect.affectedness_explanation
        )

    @pytest.mark.parametrize(
        "cvss_vector",
        [
            None,  # no CVSS scores
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N",  # score 3.5
        ],
    )
    def test_defer_moderate_impact_low_or_no_cvss(
        self, cvss_vector, ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        flaw = flaw_with_cvss(Impact.MODERATE, cvss_vector)
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=ps_stream_with_moderate_tracker.name,
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER
        assert "Impact is MODERATE" in affect.affectedness_explanation
        assert "below 7.0" in affect.affectedness_explanation

    def test_no_defer_moderate_impact_high_cvss(
        self, ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        flaw = flaw_with_cvss(
            Impact.MODERATE, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=ps_stream_with_moderate_tracker.name,
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution != Affect.AffectResolution.DEFER

    def test_no_defer_low_impact_community(self, community_ps_stream_with_tracker):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=community_ps_stream_with_tracker.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution != Affect.AffectResolution.DEFER

    # ── AFFECTED/DELEGATED ───────────────────────────────────────────────────

    @pytest.mark.parametrize(
        "impact", [Impact.IMPORTANT, Impact.CRITICAL, Impact.NOVALUE]
    )
    def test_delegated_high_or_novalue_impact_has_default_streams(
        self, impact, ps_stream_with_default
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=impact),
            ps_update_stream=ps_stream_with_default.name,
            impact=impact,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED
        assert "DELEGATED" in affect.affectedness_explanation
        assert "tracker should be filed" in affect.affectedness_explanation

    def test_delegated_moderate_impact_high_cvss(
        self, ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        flaw = flaw_with_cvss(
            Impact.MODERATE, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=ps_stream_with_moderate_tracker.name,
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    def test_delegated_community_low_impact_with_default_streams(
        self, community_ps_stream_with_tracker
    ):
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=community_ps_stream_with_tracker.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    # ── stream impact threshold ──────────────────────────────────────────────

    @pytest.mark.parametrize("impact", [Impact.LOW, Impact.MODERATE, Impact.IMPORTANT])
    def test_defer_below_stream_impact_threshold(
        self, impact, ps_stream_with_impact_threshold, flaw_with_cvss
    ):
        """Impact below the stream's configured minimum impact is deferred."""
        stream = ps_stream_with_impact_threshold(Impact.CRITICAL)
        # high CVSS so the MODERATE case is not deferred by the CVSS rule instead
        flaw = flaw_with_cvss(impact, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=stream.name,
            impact=impact,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER
        assert "below the minimum impact" in affect.affectedness_explanation
        assert "CRITICAL" in affect.affectedness_explanation

    def test_delegated_at_stream_impact_threshold(
        self, ps_stream_with_impact_threshold
    ):
        """Impact equal to the stream's configured minimum impact is delegated."""
        stream = ps_stream_with_impact_threshold(Impact.IMPORTANT)
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.IMPORTANT),
            ps_update_stream=stream.name,
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    def test_delegated_above_stream_impact_threshold(
        self, ps_stream_with_impact_threshold
    ):
        """Impact above the stream's configured minimum impact is delegated."""
        stream = ps_stream_with_impact_threshold(Impact.IMPORTANT)
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.CRITICAL),
            ps_update_stream=stream.name,
            impact=Impact.CRITICAL,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    def test_stream_impact_threshold_skipped_for_community(
        self, ps_stream_with_impact_threshold
    ):
        """Community streams ignore the stream impact threshold (always informed)."""
        stream = ps_stream_with_impact_threshold(Impact.CRITICAL)
        stream.ps_module.ps_product.business_unit = "Community"
        stream.ps_module.ps_product.save()
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_update_stream=stream.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    def test_delegated_below_stream_impact_threshold_kev_mi(
        self, state, ps_stream_with_impact_threshold
    ):
        """Approved KEV/MI are not deferred by the stream impact threshold."""
        stream = ps_stream_with_impact_threshold(Impact.CRITICAL)
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.IMPORTANT, major_incident_state=state),
            ps_update_stream=stream.name,
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    def test_delegated_kev_mi_moderate_high_cvss_below_stream_impact_threshold(
        self, state, ps_stream_with_impact_threshold
    ):
        """
        Approved KEV/MI with MODERATE impact and a high CVSS score are not
        deferred by the stream impact threshold.
        """
        stream = ps_stream_with_impact_threshold(Impact.CRITICAL)
        flaw = FlawFactory(impact=Impact.MODERATE, major_incident_state=state)
        FlawCVSSFactory(
            flaw=flaw,
            issuer=FlawCVSS.CVSSIssuer.REDHAT,
            version=FlawCVSS.CVSSVersion.VERSION3,
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # score 7.5
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=stream.name,
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    def test_defer_kev_mi_low_impact(self, state, ps_stream_with_impact_threshold):
        """The LOW impact DEFER rule still applies to approved KEV/MI."""
        stream = ps_stream_with_impact_threshold(Impact.CRITICAL)
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW, major_incident_state=state),
            ps_update_stream=stream.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER
        assert "Impact is LOW" in affect.affectedness_explanation

    @pytest.mark.parametrize(
        "state",
        [
            Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        ],
    )
    def test_defer_kev_mi_moderate_without_high_cvss(
        self, state, ps_stream_with_impact_threshold
    ):
        """
        The MODERATE-without-high-CVSS DEFER rule still applies to approved KEV/MI.
        """
        stream = ps_stream_with_impact_threshold(Impact.CRITICAL)
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.MODERATE, major_incident_state=state),
            ps_update_stream=stream.name,
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER
        assert "below 7.0" in affect.affectedness_explanation

    # ── Hummingbird (HUM) skips mod7 DEFER check ────────────────────────────

    def test_hummingbird_low_impact_skips_defer(
        self, hummingbird_ps_stream_with_moderate_tracker
    ):
        stream = hummingbird_ps_stream_with_moderate_tracker
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_module=stream.ps_module.name,
            ps_update_stream=stream.name,
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED
        assert "Hummingbird module" in affect.affectedness_explanation
        assert (
            "trackers are always filed regardless of impact and/or CVSS score"
            in affect.affectedness_explanation
        )

    def test_hummingbird_moderate_low_cvss_skips_defer(
        self, hummingbird_ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        stream = hummingbird_ps_stream_with_moderate_tracker
        flaw = flaw_with_cvss(
            Impact.MODERATE,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N",  # score 3.5
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_module=stream.ps_module.name,
            ps_update_stream=stream.name,
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    def test_hummingbird_moderate_low_cvss_skips_defer_when_ps_module_not_denormalized(
        self, hummingbird_ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        """
        Regression test: apps.ace.tasks._sync_affects_from_results constructs an
        Affect with only ps_update_stream (and purl) set, then calls auto_resolve()
        BEFORE save() — the only place that denormalizes ps_update_stream into
        ps_module. auto_resolve() must not rely on self.ps_module being populated
        to correctly detect hummingbird streams and skip the DEFER check.
        """
        stream = hummingbird_ps_stream_with_moderate_tracker
        flaw = flaw_with_cvss(
            Impact.MODERATE,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N",  # score 3.5
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=stream.name,
            impact=Impact.MODERATE,
        )
        assert affect.ps_module == ""
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    # ── UBI packages skip mod7 DEFER check ──────────────────────────────────

    def test_ubi_low_impact_skips_defer(self, ubi_ps_stream_with_moderate_tracker):
        stream = ubi_ps_stream_with_moderate_tracker
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_module=stream.ps_module.name,
            ps_update_stream=stream.name,
            ps_component="ubi-test-component",
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED
        assert "UBI component" in affect.affectedness_explanation
        assert (
            "trackers are always filed regardless of impact and/or CVSS score"
            in affect.affectedness_explanation
        )

    def test_ubi_moderate_low_cvss_skips_defer(
        self, ubi_ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        stream = ubi_ps_stream_with_moderate_tracker
        flaw = flaw_with_cvss(
            Impact.MODERATE,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N",  # score 3.5
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_module=stream.ps_module.name,
            ps_update_stream=stream.name,
            ps_component="ubi-test-component",
            impact=Impact.MODERATE,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED
        assert "UBI component" in affect.affectedness_explanation
        assert (
            "trackers are always filed regardless of impact and/or CVSS score"
            in affect.affectedness_explanation
        )

    def test_ubi_moderate_low_cvss_skips_defer_when_ps_module_not_denormalized(
        self, ubi_ps_stream_with_moderate_tracker, flaw_with_cvss
    ):
        """
        Regression test: apps.ace.tasks._sync_affects_from_results constructs an
        Affect with ps_update_stream, purl, and ps_component set, then calls
        auto_resolve() BEFORE save() — the only place that denormalizes
        ps_update_stream into ps_module. auto_resolve() must not rely on
        self.ps_module being populated to correctly detect UBI packages and skip
        the DEFER check.
        """
        stream = ubi_ps_stream_with_moderate_tracker
        flaw = flaw_with_cvss(
            Impact.MODERATE,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N",  # score 3.5
        )
        affect = AffectFactory.build(
            flaw=flaw,
            ps_update_stream=stream.name,
            ps_component="ubi-test-component",
            impact=Impact.MODERATE,
        )
        assert affect.ps_module == ""
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DELEGATED

    def test_non_ubi_component_still_defers(self, ubi_ps_stream_with_moderate_tracker):
        """A component not in the UBI list should still be subject to mod7 DEFER."""
        stream = ubi_ps_stream_with_moderate_tracker
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_module=stream.ps_module.name,
            ps_update_stream=stream.name,
            ps_component="not-a-ubi-package",
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER

    def test_ubi_wrong_ps_module_still_defers(self):
        """A UBI component for rhel-8 should NOT bypass DEFER on rhel-9."""
        UbiPackage.objects.create(name="brotli", ps_module="rhel-8")
        ps_product = PsProductFactory(business_unit="RHEL")
        ps_module = PsModuleFactory(ps_product=ps_product, name="rhel-9")
        stream = PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            moderate_to_ps_module=ps_module,
            unacked_to_ps_module=None,
        )
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.LOW),
            ps_module="rhel-9",
            ps_update_stream=stream.name,
            ps_component="brotli",
            impact=Impact.LOW,
        )
        affect.auto_resolve()
        assert affect.affectedness == Affect.AffectAffectedness.AFFECTED
        assert affect.resolution == Affect.AffectResolution.DEFER


@pytest.mark.django_db
class TestAffectIsUbi:
    """Test UBI label logic for affects"""

    @pytest.mark.enable_signals
    def test_ubi_latest_z_stream(self):
        """Latest Z-stream with UBI component should get UBI label"""
        ps_module = PsModuleFactory(name="rhel-9")

        # Old EUS stream (not active)
        PsUpdateStreamFactory(
            name="rhel-9.2.z",
            ps_module=ps_module,
            eus_to_ps_module=ps_module,
            active_to_ps_module=None,
        )
        # Latest Z-stream (active)
        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )

        # Create UBI package
        UbiPackage.objects.create(name="curl", ps_module="rhel-9")

        affect = AffectFactory(
            ps_update_stream="rhel-9.8.z",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect.is_ubi() is True
        assert "ubi" in affect.labels

    @pytest.mark.enable_signals
    def test_no_ubi_old_eus_stream(self):
        """Old EUS stream should NOT get UBI label even with UBI component"""
        ps_module = PsModuleFactory(name="rhel-9")

        # Old EUS stream (not active)
        PsUpdateStreamFactory(
            name="rhel-9.2.z",
            ps_module=ps_module,
            eus_to_ps_module=ps_module,
            active_to_ps_module=None,
        )
        # Latest Z-stream (active)
        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )

        # Create UBI package
        UbiPackage.objects.create(name="curl", ps_module="rhel-9")

        affect = AffectFactory(
            ps_update_stream="rhel-9.2.z",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect.is_ubi() is False
        assert "ubi" not in affect.labels

    @pytest.mark.enable_signals
    def test_ubi_next_y_streams(self):
        """All future Y-streams (newer than latest Z) should get UBI label"""
        ps_module = PsModuleFactory(name="rhel-9")

        # Latest Z-stream
        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        # Old Y-stream (older than latest Z) - should NOT get UBI
        PsUpdateStreamFactory(
            name="rhel-9.7",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        # Future Y-streams (newer than latest Z) - should get UBI
        PsUpdateStreamFactory(
            name="rhel-9.9",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        PsUpdateStreamFactory(
            name="rhel-9.10",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )

        # Create UBI package
        UbiPackage.objects.create(name="curl", ps_module="rhel-9")

        # Old Y-stream should NOT get UBI (older than latest Z)
        affect_9_7 = AffectFactory(
            ps_update_stream="rhel-9.7",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        # Future Y-streams should get UBI
        affect_9_9 = AffectFactory(
            ps_update_stream="rhel-9.9",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect_9_10 = AffectFactory(
            ps_update_stream="rhel-9.10",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect_9_7.is_ubi() is False
        assert "ubi" not in affect_9_7.labels
        assert affect_9_9.is_ubi() is True
        assert "ubi" in affect_9_9.labels
        assert affect_9_10.is_ubi() is True
        assert "ubi" in affect_9_10.labels

    @pytest.mark.enable_signals
    def test_ubi_only_latest_z_not_older_active_z(self):
        """
        When there are multiple active Z-streams, only the latest should get UBI label.
        This tests the bug where is_latest_z was checking if stream is ANY active Z,
        not specifically the LATEST one.
        """
        ps_module = PsModuleFactory(name="rhel-9")

        # Multiple active Z-streams - only the latest (9.8.z) should get UBI
        PsUpdateStreamFactory(
            name="rhel-9.6.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,  # Active but not latest
        )
        PsUpdateStreamFactory(
            name="rhel-9.7.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,  # Active but not latest
        )
        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,  # Latest Z-stream
        )

        # Create UBI package
        UbiPackage.objects.create(name="curl", ps_module="rhel-9")

        # Older active Z-streams should NOT get UBI
        affect_9_6_z = AffectFactory(
            ps_update_stream="rhel-9.6.z",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect_9_7_z = AffectFactory(
            ps_update_stream="rhel-9.7.z",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        # Latest Z-stream should get UBI
        affect_9_8_z = AffectFactory(
            ps_update_stream="rhel-9.8.z",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect_9_6_z.is_ubi() is False
        assert "ubi" not in affect_9_6_z.labels
        assert affect_9_7_z.is_ubi() is False
        assert "ubi" not in affect_9_7_z.labels
        # This should pass
        assert affect_9_8_z.is_ubi() is True
        assert "ubi" in affect_9_8_z.labels

    @pytest.mark.enable_signals
    def test_no_ubi_inactive_y_stream(self):
        """Inactive Y-stream should NOT get UBI label"""
        ps_module = PsModuleFactory(name="rhel-9")

        # Latest Z-stream
        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        # Active Y-stream
        PsUpdateStreamFactory(
            name="rhel-9.9",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        # Inactive Y-stream (not linked to active_to_ps_module)
        PsUpdateStreamFactory(
            name="rhel-9.10",
            ps_module=ps_module,
            active_to_ps_module=None,  # Not active
        )

        # Create UBI package
        UbiPackage.objects.create(name="curl", ps_module="rhel-9")

        affect = AffectFactory(
            ps_update_stream="rhel-9.10",  # Inactive Y
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect.is_ubi() is False
        assert "ubi" not in affect.labels

    @pytest.mark.enable_signals
    def test_no_ubi_non_ubi_component(self):
        """Active stream with non-UBI component should NOT get UBI label"""
        ps_module = PsModuleFactory(name="rhel-9")

        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )

        affect = AffectFactory(
            ps_update_stream="rhel-9.8.z",
            ps_component="non-ubi-package",  # Not in UbiPackage table
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect.is_ubi() is False
        assert "ubi" not in affect.labels

    @pytest.mark.enable_signals
    def test_natural_sort_9_vs_10(self):
        """Verify natural sorting works: 9.9 < 9.10 (not 9.10 < 9.9)"""
        ps_module = PsModuleFactory(name="rhel-9")

        # Latest Z-stream at 9.8
        PsUpdateStreamFactory(
            name="rhel-9.8.z",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        # Both active Y-streams (both > 9.8)
        PsUpdateStreamFactory(
            name="rhel-9.9",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )
        PsUpdateStreamFactory(
            name="rhel-9.10",
            ps_module=ps_module,
            active_to_ps_module=ps_module,
        )

        # Create UBI package
        UbiPackage.objects.create(name="curl", ps_module="rhel-9")

        # Both future Y-streams should get UBI (natural sort: 9.9 and 9.10 both > 9.8)
        affect_9_9 = AffectFactory(
            ps_update_stream="rhel-9.9",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect_9_10 = AffectFactory(
            ps_update_stream="rhel-9.10",
            ps_component="curl",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )

        assert affect_9_9.is_ubi() is True
        assert affect_9_10.is_ubi() is True


@pytest.mark.enable_signals
class TestAffectednessExplanationClearing:
    """Tests for the affectedness_explanation clearing signal."""

    @pytest.mark.django_db
    def test_explanation_cleared_on_manual_affectedness_change(self):
        """When a user changes affectedness, the explanation is cleared."""
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect.affectedness_explanation = "Auto-resolved explanation"
        affect.save()

        # Change affectedness manually (no _auto_resolved flag)
        affect.affectedness = Affect.AffectAffectedness.NEW
        affect.resolution = Affect.AffectResolution.NOVALUE
        affect.save()

        affect.refresh_from_db()
        assert affect.affectedness_explanation == ""

    @pytest.mark.django_db
    def test_explanation_cleared_on_manual_resolution_change(self):
        """When a user changes resolution, the explanation is cleared."""
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DEFER,
        )
        affect.affectedness_explanation = "Auto-resolved to DEFER"
        affect.save()

        # Change resolution manually
        affect.resolution = Affect.AffectResolution.WONTFIX
        affect.save()

        affect.refresh_from_db()
        assert affect.affectedness_explanation == ""

    @pytest.mark.django_db
    def test_explanation_preserved_when_auto_resolved(self, ps_stream_with_default):
        """auto_resolve sets _auto_resolved flag, so explanation survives save."""
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.IMPORTANT),
            ps_update_stream=ps_stream_with_default.name,
            ps_component="kernel",
            purl="pkg:rpm/redhat/kernel",
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        explanation = affect.affectedness_explanation
        assert explanation != ""

        affect.save()

        affect.refresh_from_db()
        assert affect.affectedness_explanation == explanation

    @pytest.mark.enable_signals
    @pytest.mark.django_db
    def test_explanation_cleared_after_auto_resolve_then_manual_change(
        self, ps_stream_with_default
    ):
        """After auto_resolve + save, a manual status change should clear the explanation."""
        affect = AffectFactory.build(
            flaw=FlawFactory(impact=Impact.IMPORTANT),
            ps_update_stream=ps_stream_with_default.name,
            ps_component="kernel",
            purl="pkg:rpm/redhat/kernel",
            impact=Impact.IMPORTANT,
        )
        affect.auto_resolve()
        explanation = affect.affectedness_explanation
        assert explanation != ""

        # First save preserves auto_resolved explanation
        affect.save()
        affect.refresh_from_db()
        assert affect.affectedness_explanation == explanation

        # Manual status change should clear the explanation
        affect.resolution = Affect.AffectResolution.WONTFIX
        affect.save()

        affect.refresh_from_db()
        assert affect.affectedness_explanation == ""

    @pytest.mark.django_db
    def test_explanation_preserved_when_manually_edited(self):
        """If a human manually edits the explanation, it's preserved even if status changes."""
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        affect.affectedness_explanation = "Original explanation"
        affect.save()

        # User manually edits the explanation AND changes status
        affect.affectedness_explanation = "Human-edited explanation"
        affect.resolution = Affect.AffectResolution.WONTFIX
        affect.save()

        affect.refresh_from_db()
        assert affect.affectedness_explanation == "Human-edited explanation"

    @pytest.mark.django_db
    def test_explanation_preserved_when_non_status_fields_change(self):
        """Changing impact or ps_component should not clear explanation."""
        # pin the flaw impact so the affect override can later be raised to
        # MODERATE without exceeding the flaw impact
        affect = AffectFactory(
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            flaw__impact=Impact.MODERATE,
            impact=Impact.LOW,
            flaw=FlawFactory(impact=Impact.MODERATE),
        )
        affect.affectedness_explanation = "Explanation to preserve"
        affect.save()

        # Change impact but keep affectedness/resolution the same
        affect.impact = Impact.MODERATE
        affect.save()

        affect.refresh_from_db()
        assert affect.affectedness_explanation == "Explanation to preserve"
