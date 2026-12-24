"""
osidb-service
"""

from django.apps import AppConfig


class OSIDBConfig(AppConfig):
    name = "osidb"

    def ready(self):
        from . import signals  # noqa: F401
        from .dls import register_dls_metrics

        # Register the celery.dls.size observable gauge. The OTel SDK may not
        # be configured yet at this point (it is set up later in the web/worker
        # process lifecycle), but the API's proxy meter rebinds the instrument
        # once a MeterProvider is installed.
        register_dls_metrics()
