import pytest

from osidb.models import Flaw
from osidb.models.flaw.cvss import FlawCVSS
from osidb.models.ps_constants import UbiPackage
from osidb.tests.factories import (
    FlawCVSSFactory,
    FlawFactory,
    PsModuleFactory,
    PsProductFactory,
    PsUpdateStreamFactory,
)


def _make_ps_hierarchy(business_unit="RHEL", moderate=False, default=False):
    """Create PsProduct → PsModule → PsUpdateStream and return the stream."""
    ps_product = PsProductFactory(business_unit=business_unit)
    ps_module = PsModuleFactory(ps_product=ps_product)
    return ps_module, PsUpdateStreamFactory(
        ps_module=ps_module,
        active_to_ps_module=ps_module,
        default_to_ps_module=ps_module if default else None,
        moderate_to_ps_module=ps_module if moderate else None,
        unacked_to_ps_module=None,
    )


@pytest.fixture
def ps_update_stream_no_module():
    return PsUpdateStreamFactory(ps_module=None)


@pytest.fixture
def ps_stream_not_moderate():
    """Non-community stream that is neither moderate nor default."""
    _, stream = _make_ps_hierarchy(moderate=False, default=False)
    return stream


@pytest.fixture
def ps_stream_with_default():
    """Non-community stream with default_to_ps_module set (IMPORTANT/CRITICAL tracker stream)."""
    _, stream = _make_ps_hierarchy(moderate=False, default=True)
    return stream


@pytest.fixture
def ps_stream_moderate_no_default():
    """Non-community stream that is moderate but has no default streams on the module."""
    _, stream = _make_ps_hierarchy(moderate=True, default=False)
    return stream


@pytest.fixture
def ps_stream_moderate_no_tracker_streams():
    """
    Non-community stream whose module has no moderate or unacked tracker streams.

    The stream's ps_module FK points to module_A (used for OOSS check via is_moderate),
    but moderate_to_ps_module points to module_B so that module_A.moderate_ps_update_streams
    is empty — triggering WONTFIX for LOW/MODERATE impacts.
    """
    ps_product = PsProductFactory(business_unit="RHEL")
    module_a = PsModuleFactory(ps_product=ps_product)
    module_b = PsModuleFactory(ps_product=ps_product)
    # Stream belongs to module_a, but its moderate link points to module_b
    stream = PsUpdateStreamFactory(
        ps_module=module_a,
        active_to_ps_module=module_a,
        moderate_to_ps_module=module_b,
        default_to_ps_module=None,
        unacked_to_ps_module=None,
    )
    return stream


@pytest.fixture
def ps_stream_with_moderate_tracker():
    """
    Non-community stream that is moderate and has a separate moderate tracker stream
    defined on the module, so it passes both OOSS and WONTFIX checks.
    """
    ps_product = PsProductFactory(business_unit="RHEL")
    ps_module = PsModuleFactory(ps_product=ps_product)
    return PsUpdateStreamFactory(
        ps_module=ps_module,
        active_to_ps_module=ps_module,
        moderate_to_ps_module=ps_module,
        unacked_to_ps_module=None,
    )


@pytest.fixture
def ps_stream_with_impact_threshold():
    """
    Factory fixture: call with an Impact to get a non-community stream that is both
    default and moderate (so it passes OOSS and WONTFIX for any impact) and carries
    the given minimum impact threshold.
    """

    def _make(impact):
        ps_product = PsProductFactory(business_unit="RHEL")
        ps_module = PsModuleFactory(ps_product=ps_product)
        return PsUpdateStreamFactory(
            ps_module=ps_module,
            active_to_ps_module=ps_module,
            default_to_ps_module=ps_module,
            moderate_to_ps_module=ps_module,
            unacked_to_ps_module=None,
            impact=impact,
        )

    return _make


@pytest.fixture
def community_ps_stream_not_moderate():
    """Community stream that is neither default nor moderate."""
    _, stream = _make_ps_hierarchy(
        business_unit="Community", moderate=False, default=False
    )
    return stream


@pytest.fixture
def community_ps_stream_default_only():
    """Community stream that is default but not moderate (default counts as full support for community)."""
    _, stream = _make_ps_hierarchy(
        business_unit="Community", moderate=False, default=True
    )
    return stream


@pytest.fixture
def community_ps_stream_with_tracker():
    """
    Community stream that is both default and moderate, with a tracker stream defined,
    so it passes OOSS and WONTFIX checks and reaches the DELEGATED fallback.
    """
    ps_product = PsProductFactory(business_unit="Community")
    ps_module = PsModuleFactory(ps_product=ps_product)
    return PsUpdateStreamFactory(
        ps_module=ps_module,
        active_to_ps_module=ps_module,
        default_to_ps_module=ps_module,
        moderate_to_ps_module=ps_module,
        unacked_to_ps_module=None,
    )


@pytest.fixture
def hummingbird_ps_stream_with_moderate_tracker():
    """
    Hummingbird (bts_key="HUM") stream that passes OOSS and WONTFIX checks.
    Used to verify that the mod7 DEFER check is skipped for HUM modules.
    """
    ps_product = PsProductFactory(business_unit="RHEL")
    ps_module = PsModuleFactory(ps_product=ps_product, bts_key="HUM")
    return PsUpdateStreamFactory(
        ps_module=ps_module,
        active_to_ps_module=ps_module,
        moderate_to_ps_module=ps_module,
        unacked_to_ps_module=None,
    )


@pytest.fixture
def ubi_ps_stream_with_moderate_tracker():
    """
    Non-community RHEL stream that passes OOSS and WONTFIX checks, with a UBI package
    record linking the component to the module. Used to verify the mod7 DEFER check
    is skipped for UBI packages.
    """
    ps_product = PsProductFactory(business_unit="RHEL")
    ps_module = PsModuleFactory(ps_product=ps_product, name="rhel-8")
    # Create a Z-stream so Y-streams can be recognized as "future"
    PsUpdateStreamFactory(
        name="rhel-8.10.z",
        ps_module=ps_module,
        active_to_ps_module=ps_module,
    )
    # Create a Y-stream (future relative to 8.10.z)
    stream = PsUpdateStreamFactory(
        name="rhel-8.11",
        ps_module=ps_module,
        active_to_ps_module=ps_module,
        moderate_to_ps_module=ps_module,
        unacked_to_ps_module=None,
    )
    UbiPackage.objects.create(name="ubi-test-component", ps_module="rhel-8")
    return stream


@pytest.fixture
def flaw_with_cvss():
    """
    Factory fixture: call with (impact, cvss_vector) to get a saved Flaw with
    an RH CVSSv3 score. Pass cvss_vector=None to get a flaw with no CVSS scores.
    """

    def _make(impact, cvss_vector=None):
        # deterministic incident state so stream impact threshold tests
        # are not affected by the KEV/MI exemption
        flaw = FlawFactory(
            impact=impact, major_incident_state=Flaw.FlawMajorIncident.NOVALUE
        )
        if cvss_vector is not None:
            FlawCVSSFactory(
                flaw=flaw,
                issuer=FlawCVSS.CVSSIssuer.REDHAT,
                version=FlawCVSS.CVSSVersion.VERSION3,
                vector=cvss_vector,
            )
        return flaw

    return _make
