from typing import Type
from unittest.mock import patch

import pytest
from django.db import models

from osidb.helpers import get_model_fields
from osidb.models import (
    Affect,
    Impact,
    PsContact,
    PsModule,
    PsProduct,
    PsUpdateStream,
    Tracker,
)
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsProductFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

from ..constants import PROPERTIES_MAP
from ..core import (
    close_inactive_stream_delegated_affects,
    fetch_product_definitions,
    get_inactive_stream_delegated_affects,
    sanitize_product_definitions,
    sync_ps_contacts,
    sync_ps_products_modules,
    sync_ps_update_streams,
)

pytestmark = pytest.mark.unit

PRODUCT_DEFINITIONS_CASSETTE = (
    "TestProductDefinitionsCollection.product_definitions.yaml"
)


class TestProductDefinitionsCollection:
    def sample_data(self, raw_data):
        """take only sample of the raw data"""
        to_keep = {
            "ps_modules": [
                "cfme-5",
                "cfme-6",
                "rhint-dv-1",
                "rhint-debezium-1",
                "rhint-debezium-2",
                "rhint-serv-1",
                "rhint-serv-2",
                "rhint-operator-1",
                "rhelsa-7",
                "fuse-7",
                "fuse-6",
                "fis-2",
            ],
            "ps_update_streams": [
                "cfme-5.2",
                "cfme-5.3",
                "cfme-5.4",
                "cfme-5.5",
                "cfme-5.6",
                "cfme-5.7",
                "cfme-5.8",
                "cfme-5.9",
                "cfme-5.10",
                "cfme-5.11",
                "cfme-5",
                "rhint-dv-1",
                "rhelsa-7.1",
                "rhelsa-7.2",
                "fuse-7",
                "fuse-7.0.0",
                "fuse-7.1.0",
                "fuse-7.2.0",
                "fuse-7.3.0",
                "fuse-7.3.1",
                "fuse-7.4.0",
            ],
            "ps_products": ["cfme", "rhint", "rhelsa", "fuse"],
        }

        sampled_data = {
            "contacts": {
                key: value for key, value in list(raw_data["contacts"].items())[0:10]
            },
        }

        for data_type, items_to_keep in to_keep.items():
            sampled_data[data_type] = {
                item_to_keep: raw_data[data_type][item_to_keep]
                for item_to_keep in items_to_keep
            }

        return sampled_data

    def check_fields_population(
        self, model: Type[models.Model], unique_field: str, raw_data: dict
    ):
        """Check model fields population compared to raw_data"""
        fields = get_model_fields(model)
        for key, value in raw_data.items():
            instance = model.objects.get(**{unique_field: key})
            for field in raw_data[key]:
                if field in fields:
                    if raw_data[key].get(field):
                        assert getattr(instance, field)

    @pytest.mark.default_cassette(PRODUCT_DEFINITIONS_CASSETTE)
    @pytest.mark.vcr
    def test_sanitize(self, product_definition_url):
        raw_data = fetch_product_definitions(url=product_definition_url)
        (
            ps_products,
            ps_modules,
            ps_update_streams,
            ps_contacts,
        ) = sanitize_product_definitions(raw_data)

        def check_sanitized_data(data: dict, data_type: str):
            for property_name, _property in PROPERTIES_MAP.get(data_type, {}).items():
                for nested_property_name, new_property_name in _property.items():
                    for item in data.values():
                        nested_property = item.get(property_name, {}).get(
                            nested_property_name
                        )
                        if nested_property is not None:
                            assert new_property_name in item

        for data, data_type in (
            (ps_products, "ps_products"),
            (ps_modules, "ps_modules"),
            (ps_update_streams, "ps_update_streams"),
            (ps_contacts, "ps_contacts"),
        ):
            check_sanitized_data(data, data_type)

    @pytest.mark.default_cassette(PRODUCT_DEFINITIONS_CASSETTE)
    @pytest.mark.vcr
    def test_ps_contacts_sync(self, product_definition_url):
        raw_data = self.sample_data(
            fetch_product_definitions(url=product_definition_url)
        )
        _, _, _, ps_contacts = sanitize_product_definitions(raw_data)

        sync_ps_contacts(ps_contacts)

        # Check all synced
        assert PsContact.objects.count() == len(ps_contacts)

        # Check fields population
        self.check_fields_population(PsContact, "username", ps_contacts)

    @pytest.mark.default_cassette(PRODUCT_DEFINITIONS_CASSETTE)
    @pytest.mark.vcr
    def test_ps_update_streams_sync(self, product_definition_url):
        raw_data = self.sample_data(
            fetch_product_definitions(url=product_definition_url)
        )
        _, _, ps_update_streams, _ = sanitize_product_definitions(raw_data)

        sync_ps_update_streams(ps_update_streams)

        # Check all synced
        assert PsUpdateStream.objects.count() == len(ps_update_streams)

        # Check fields population
        self.check_fields_population(PsUpdateStream, "name", ps_update_streams)

    def test_ps_update_streams_sync_impact(self):
        """
        test that the lowercase product definitions impact
        is normalized to the uppercase OSIDB Impact choice
        """
        sync_ps_update_streams({"rhel-10.0": {"impact": "critical"}})

        assert PsUpdateStream.objects.get(name="rhel-10.0").impact == Impact.CRITICAL

    @pytest.mark.default_cassette(PRODUCT_DEFINITIONS_CASSETTE)
    @pytest.mark.vcr
    def test_ps_products_modules_sync(self, product_definition_url):
        raw_data = self.sample_data(
            fetch_product_definitions(url=product_definition_url)
        )
        ps_products, ps_modules, _, _ = sanitize_product_definitions(raw_data)

        sync_ps_products_modules(ps_products, ps_modules)

        # Check all synced
        assert PsProduct.objects.count() == len(ps_products)
        assert PsModule.objects.count() == len(ps_modules)

        # Check fields population
        self.check_fields_population(PsProduct, "short_name", ps_products)
        self.check_fields_population(PsModule, "name", ps_modules)

    @pytest.mark.default_cassette(PRODUCT_DEFINITIONS_CASSETTE)
    @pytest.mark.vcr
    def test_additional_ps_update_stream_module_link(self, product_definition_url):
        raw_data = self.sample_data(
            fetch_product_definitions(url=product_definition_url)
        )
        (
            ps_products,
            ps_modules,
            ps_update_streams,
            _,
        ) = sanitize_product_definitions(raw_data)

        # Sync PS Products and Modules without previously
        # syncing Update Streams
        sync_ps_products_modules(ps_products, ps_modules)

        module1 = PsModule.objects.get(name="fuse-7")
        assert not module1.ps_update_streams.all()
        assert not module1.active_ps_update_streams.all()
        assert not module1.default_ps_update_streams.all()

        # cfme-5 and fuse-7 has the unacked stream defined
        # differently according to ps_update_streams array
        module2 = PsModule.objects.get(name="cfme-5")
        assert not module2.ps_update_streams.all()
        assert not module2.active_ps_update_streams.all()
        assert not module2.default_ps_update_streams.all()

        # Sync PS Update Streams and resync Products and Modules
        sync_ps_update_streams(ps_update_streams)
        sync_ps_products_modules(ps_products, ps_modules)
        # redefine the variables as the recreated
        # PS modules now have different UUIDs
        module1 = PsModule.objects.get(name="fuse-7")
        module2 = PsModule.objects.get(name="cfme-5")
        assert module1.ps_update_streams.all()
        assert module1.active_ps_update_streams.all()
        assert module1.default_ps_update_streams.all()
        assert module2.ps_update_streams.all()
        # cfme-5 has no active streams any more
        assert not module2.active_ps_update_streams.all()
        assert not module2.default_ps_update_streams.all()

        # check that unacked PS update stream is not omitted
        assert module1.unacked_ps_update_stream
        assert module1.unacked_ps_update_stream.first().name == "fuse-7"
        assert sorted(
            module1.moderate_ps_update_streams.values_list("name", flat=True)
        ) == [
            "fuse-7",
            "fuse-7.0.0",
        ]

    def test_inactive_stream_delegated_candidates(self):
        """
        only DELEGATED affects without a tracker on inactive streams are selected for closing
        """
        ps_product = PsProductFactory()
        ps_module = PsModuleFactory(ps_product=ps_product)
        inactive = PsUpdateStreamFactory(ps_module=ps_module, active_to_ps_module=None)
        active = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affected = Affect.AffectAffectedness.AFFECTED
        delegated = Affect.AffectResolution.DELEGATED
        # the only expected candidate
        target = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        # inactive stream but with an open tracker
        with_tracker = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        TrackerFactory(
            affects=[with_tracker],
            embargoed=flaw.embargoed,
            ps_update_stream=inactive.name,
            status="NEW",
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        # inactive stream but with a closed tracker
        with_closed_tracker = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        TrackerFactory(
            affects=[with_closed_tracker],
            embargoed=flaw.embargoed,
            ps_update_stream=inactive.name,
            status="CLOSED",
            type=Tracker.BTS2TYPE[ps_module.bts_name],
        )
        # active stream
        AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=active.name,
        )
        # inactive stream but not AFFECTED:DELEGATED
        AffectFactory(
            flaw=flaw,
            affectedness=Affect.AffectAffectedness.NEW,
            ps_update_stream=inactive.name,
        )
        candidates = get_inactive_stream_delegated_affects()
        assert {affect.uuid for affect in candidates} == {target.uuid}

    def test_close_inactive_stream_delegated_affects(self):
        ps_module = PsModuleFactory(ps_product=PsProductFactory())
        inactive = PsUpdateStreamFactory(ps_module=ps_module, active_to_ps_module=None)
        active = PsUpdateStreamFactory(ps_module=ps_module)
        flaw = FlawFactory()
        affected = Affect.AffectAffectedness.AFFECTED
        delegated = Affect.AffectResolution.DELEGATED
        target = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        untouched = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=active.name,
        )
        original_ps_module = target.ps_module
        original_team = target.team
        assert close_inactive_stream_delegated_affects() == 1
        target.refresh_from_db()
        untouched.refresh_from_db()
        assert target.affectedness == affected
        assert target.resolution == Affect.AffectResolution.OOSS
        assert target.affectedness_explanation
        assert target.ps_module == original_ps_module
        assert target.team == original_team
        assert untouched.resolution == delegated
        assert close_inactive_stream_delegated_affects() == 0

    def test_close_inactive_stream_delegated_affects_isolates_failure(self):
        ps_module = PsModuleFactory(ps_product=PsProductFactory())
        inactive = PsUpdateStreamFactory(ps_module=ps_module, active_to_ps_module=None)
        affected = Affect.AffectAffectedness.AFFECTED
        delegated = Affect.AffectResolution.DELEGATED
        bad_flaw = FlawFactory()
        good_flaw = FlawFactory()
        bad_affect = AffectFactory(
            flaw=bad_flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        good_affect = AffectFactory(
            flaw=good_flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        original_save = Affect.save

        def failing_save(self, *args, **kwargs):
            if self.uuid == bad_affect.uuid:
                raise RuntimeError("boom")
            return original_save(self, *args, **kwargs)

        with patch.object(Affect, "save", failing_save):
            assert close_inactive_stream_delegated_affects() == 1
        bad_affect.refresh_from_db()
        good_affect.refresh_from_db()
        assert bad_affect.resolution == delegated
        assert good_affect.resolution == Affect.AffectResolution.OOSS

    def test_close_inactive_stream_delegated_affects_rolls_back_flaw(self):
        ps_module = PsModuleFactory(ps_product=PsProductFactory())
        inactive = PsUpdateStreamFactory(ps_module=ps_module, active_to_ps_module=None)
        affected = Affect.AffectAffectedness.AFFECTED
        delegated = Affect.AffectResolution.DELEGATED
        flaw = FlawFactory()
        first = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        second = AffectFactory(
            flaw=flaw,
            affectedness=affected,
            resolution=delegated,
            ps_update_stream=inactive.name,
        )
        assert first.uuid != second.uuid
        original_save = Affect.save
        saved = []

        def failing_save(self, *args, **kwargs):
            if saved and self.uuid != saved[0]:
                raise RuntimeError("boom")
            saved.append(self.uuid)
            return original_save(self, *args, **kwargs)

        with patch.object(Affect, "save", failing_save):
            assert close_inactive_stream_delegated_affects() == 0
        first.refresh_from_db()
        second.refresh_from_db()
        assert first.resolution == delegated
        assert second.resolution == delegated
