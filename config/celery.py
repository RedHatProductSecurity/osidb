import logging

from celery import Celery, signals
from django.conf import settings
from kombu import Queue

from osidb.telemetry import (
    OtelSettings,
    configure_celery_metrics,
    configure_telemetry,
    safe_instrument,
)

logger = logging.getLogger(__name__)


app = Celery("celery")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks(lambda: settings.INSTALLED_APPS)
app.conf.task_queues = [
    Queue("high", routing_key="high"),
    # Low priority queue for bulk/periodic collector tasks (Bugzilla, Jira, CVE.org,
    # etc. imports) and housekeeping tasks so they don't starve latency-sensitive
    # tasks (Jira task sync/transition, ACE affect creation) waiting on the "high"
    # queue behind long-running imports.
    Queue("low", routing_key="low"),
    # Legacy queue names for safe migration (tasks route to new names, workers
    # consume from both old and new to avoid task loss during cutover)
    Queue("default", routing_key="default"),
    Queue("collectors", routing_key="collectors"),
]
app.conf.task_default_queue = "high"


@signals.worker_init.connect
def on_worker_init(sender=None, **kwargs):
    # gevent has no child processes and never sends worker_process_init.
    from celery.concurrency import get_implementation

    if get_implementation(sender.pool_cls).__module__ == "celery.concurrency.gevent":
        if not OtelSettings().enabled:
            return
        try:
            # Celery monkey-patches the stdlib before worker_init; gRPC must
            # be gevent-aware before configure_telemetry creates its channel.
            from grpc.experimental.gevent import init_gevent

            init_gevent()
        except Exception:
            logger.exception("Failed to initialize gRPC for gevent")
            return
        _configure_worker_telemetry(worker_name=getattr(sender, "hostname", None))


@signals.worker_process_init.connect
def on_worker_process_init(**kwargs):
    # Prefork workers must initialize the exporter in each child, not the parent.
    _configure_worker_telemetry()


def _configure_worker_telemetry(worker_name: str | None = None):
    try:
        if not OtelSettings().enabled:
            return
        configure_telemetry()
        from opentelemetry.instrumentation.celery import CeleryInstrumentor

        safe_instrument(CeleryInstrumentor())
        # Wire Celery-specific OTel metrics (task duration/count, queue depth,
        # worker active tasks). Depends on configure_telemetry() having set up
        # the MeterProvider first.
        configure_celery_metrics(worker_name=worker_name)
    except Exception:
        logger.exception("Failed to configure telemetry")


@signals.setup_logging.connect
def on_celery_setup_logging(**kwargs):
    pass
