from collections import defaultdict
from typing import Tuple

import requests
from celery.utils.log import get_task_logger
from django.conf import settings
from django.db import transaction
from django.utils.timezone import datetime, make_aware
from requests_gssapi import HTTPSPNEGOAuth

from osidb.exceptions import DataInconsistencyException
from osidb.helpers import bypass_rls, ensure_list, get_model_fields
from osidb.models import Affect, Flaw, PsContact, PsModule, PsProduct, PsUpdateStream
from osidb.signals import signal_pghistory_context

from .constants import (
    PRODUCT_DEFINITIONS_REPO_BRANCH,
    PRODUCT_DEFINITIONS_REPO_URL,
    PROPERTIES_MAP,
    PS_UPDATE_STREAM_RELATIONSHIP_TYPE,
)

logger = get_task_logger(__name__)

# GitLab URL to specific branch
PRODUCT_DEFINITIONS_URL = "/".join(
    (
        PRODUCT_DEFINITIONS_REPO_URL,
        "-",
        "jobs",
        "artifacts",
        PRODUCT_DEFINITIONS_REPO_BRANCH,
        "raw",
        "products.json",
    )
)


def fetch_product_definitions(url=PRODUCT_DEFINITIONS_URL):
    """Fetch Product Definitions from given url"""
    response = requests.get(
        url=url,
        params={"job": "build"},
        auth=HTTPSPNEGOAuth(),
        timeout=settings.DEFAULT_REQUEST_TIMEOUT,
    )
    response.raise_for_status()
    return response.json()


def sanitize_product_definitions(data: dict) -> Tuple[dict, dict, dict, dict]:
    """
    adjust product definitions data obtained from gitlab

    returns tuple with sanitized product definitions in this order:
    ps_products, ps_modules, ps_update_streams, contacts
    """

    # remap nested properties to normal properties
    for data_type, properties in PROPERTIES_MAP.items():
        for item in data[data_type].values():
            for property_name, _property in properties.items():
                for nested_property_name, new_property_name in _property.items():
                    new_property_value = item.get(property_name, {}).get(
                        nested_property_name
                    )
                    if new_property_value is not None:
                        item[new_property_name] = new_property_value

    return (
        data["ps_products"],
        data["ps_modules"],
        data["ps_update_streams"],
        # TODO: Not sure about the usage since it was not very clear
        # from the SFM2 codebase, we can eventually drop this one
        data["contacts"],
    )


def sync_ps_contacts(data: dict):
    """
    clean and re-create PS contacts from given data
    """
    PsContact.objects.all().delete()

    ps_contact_fields = get_model_fields(PsContact)
    for contact_username, contact_data in data.items():
        filtered_contact_data = {
            key: value
            for key, value in contact_data.items()
            if key in ps_contact_fields
        }

        PsContact.objects.create(username=contact_username, **filtered_contact_data)


def sync_ps_update_streams(data: dict):
    """
    clean and re-create PS update streams from given data
    """
    PsUpdateStream.objects.all().delete()

    ps_update_stream_fields = get_model_fields(PsUpdateStream)
    for stream_name, stream_data in data.items():
        filtered_stream_data = {
            key: value
            for key, value in stream_data.items()
            if key in ps_update_stream_fields
        }
        # product definitions use lowercase impact values
        # while OSIDB Impact choices are uppercase
        if "impact" in filtered_stream_data:
            filtered_stream_data["impact"] = filtered_stream_data["impact"].upper()

        PsUpdateStream.objects.create(name=stream_name, **filtered_stream_data)


def sync_ps_products_modules(ps_products_data: dict, ps_modules_data: dict):
    """
    clean and re-create PS products and PS module from given data
    """
    PsModule.objects.all().delete()
    PsProduct.objects.all().delete()

    ps_product_fields = get_model_fields(PsProduct)
    ps_module_fields = get_model_fields(PsModule)
    for product_short_name, product_data in ps_products_data.items():
        filtered_product_data = {
            key: value
            for key, value in product_data.items()
            if key in ps_product_fields
        }
        related_ps_modules = filtered_product_data.pop("ps_modules")

        ps_product = PsProduct.objects.create(
            short_name=product_short_name, **filtered_product_data
        )

        # Sync PS Product related PS Modules
        for module_name in related_ps_modules:
            module_data = ps_modules_data[module_name]
            filtered_module_data = {}
            for fname in ps_module_fields:
                if val := module_data.get(fname, False):
                    filtered_module_data[fname] = val

            # get names of the related PS Update Streams as they will be
            # synced separately after PS Module creation
            related_ps_update_streams = {
                stream_type: filtered_module_data.pop(stream_type)
                for stream_type in PS_UPDATE_STREAM_RELATIONSHIP_TYPE
                if stream_type in filtered_module_data
            }

            # TODO note that the following is probably incorrect somehow as
            # we're attempting to set multiple related objects with string
            # values but Django doesn't seem to care?

            # convert string date to an object aware of a given time zone
            for supported_dt in ["supported_from_dt", "supported_until_dt"]:
                if date := filtered_module_data.get(supported_dt):
                    filtered_module_data[supported_dt] = make_aware(
                        datetime.strptime(date, "%Y-%m-%d")
                    )

            ps_module = PsModule.objects.create(
                name=module_name, ps_product=ps_product, **filtered_module_data
            )

            # Create relations with related PS Update Streams
            for stream_type, stream_names in related_ps_update_streams.items():
                field = getattr(ps_module, stream_type)
                field.set(
                    # unacked PS update stream is string unlinke the others
                    # so we have to turn it into a list while not touch the others
                    PsUpdateStream.objects.filter(name__in=ensure_list(stream_names))
                )
                # unacked PS update stream may or may not be present in ps_updates_streams array
                # therefore we need to explicitly ensure that it is linked to PS module
                if stream_type == "unacked_ps_update_stream":
                    unacked_ps_update_stream = PsUpdateStream.objects.filter(
                        name=stream_names
                    ).first()
                    if unacked_ps_update_stream:
                        ps_module.ps_update_streams.add(unacked_ps_update_stream)


@transaction.atomic
def sync_product_definitions(
    ps_products: dict, ps_modules: dict, ps_update_streams: dict, ps_contacts: dict
):
    sync_ps_contacts(ps_contacts)
    sync_ps_update_streams(ps_update_streams)
    # PS Products and Modules need to be synced together
    # because every Product holds information about related
    # Modules, but from Module there is no way of telling
    # to which Product it relates to
    sync_ps_products_modules(ps_products, ps_modules)


def get_inactive_stream_delegated_affects():
    """
    return the affects awaiting a tracker on a stream which is no longer active
    """
    inactive_stream_names = PsUpdateStream.objects.filter(
        active_to_ps_module__isnull=True
    ).values_list("name", flat=True)
    return Affect.objects.filter(
        affectedness=Affect.AffectAffectedness.AFFECTED,
        resolution=Affect.AffectResolution.DELEGATED,
        tracker__isnull=True,
        ps_update_stream__in=inactive_stream_names,
    )


@bypass_rls
def close_inactive_stream_delegated_affects():
    affects_by_flaw = defaultdict(list)
    for affect in get_inactive_stream_delegated_affects():
        affects_by_flaw[affect.flaw_id].append(affect)
    closed_count = 0
    for flaw_id, affects in affects_by_flaw.items():
        try:
            with transaction.atomic():
                flaw = Flaw.objects.select_for_update(no_key=True).get(pk=flaw_id)
                current_affects = Affect.objects.select_for_update(no_key=True).filter(
                    uuid__in=[a.uuid for a in affects],
                    affectedness=Affect.AffectAffectedness.AFFECTED,
                    resolution=Affect.AffectResolution.DELEGATED,
                    tracker__isnull=True,
                    ps_update_stream__in=PsUpdateStream.objects.filter(
                        active_to_ps_module__isnull=True
                    ).values_list("name", flat=True),
                )
                closed = []
                for affect in current_affects:
                    affect.resolution = Affect.AffectResolution.OOSS
                    affect.affectedness_explanation = (
                        f"Stream '{affect.ps_update_stream}' is no longer active. "
                        "Resolution set to OOSS."
                    )
                    affect._auto_resolved = True
                    try:
                        with affect.defer_flaw_save():
                            affect.save(no_alerts=True, raise_validation_error=False)
                    except DataInconsistencyException:
                        logger.warning("Skipped outdated affect %s", affect.uuid)
                        continue
                    closed.append(affect)
                if closed:
                    with signal_pghistory_context(
                        "update_local_updated_dt_affect",
                        sender=Affect,
                        instance=[str(a.uuid) for a in closed],
                    ):
                        flaw.save(
                            auto_timestamps=False,
                            no_alerts=True,
                            raise_validation_error=False,
                        )
            closed_count += len(closed)
        except Exception:
            logger.exception("Failed to close affects of flaw %s", flaw_id)
    logger.info("Closed %d affects on inactive streams as OOSS", closed_count)
    return closed_count
