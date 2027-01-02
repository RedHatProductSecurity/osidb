import logging
import traceback as traceback_module

from celery import Celery, signals
from django.conf import settings
from kombu import Queue

from osidb.telemetry import OtelSettings, configure_telemetry, safe_instrument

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
        _configure_worker_telemetry()


@signals.worker_process_init.connect
def on_worker_process_init(**kwargs):
    # Prefork workers must initialize the exporter in each child, not the parent.
    _configure_worker_telemetry()


def _configure_worker_telemetry():
    try:
        if not OtelSettings().enabled:
            return
        configure_telemetry()
        from opentelemetry.instrumentation.celery import CeleryInstrumentor

        safe_instrument(CeleryInstrumentor())
    except Exception:
        logger.exception("Failed to configure telemetry")


@signals.setup_logging.connect
def on_celery_setup_logging(**kwargs):
    pass


@signals.task_failure.connect
def on_task_failure(
    sender=None,
    task_id=None,
    exception=None,
    args=None,
    kwargs=None,
    traceback=None,
    einfo=None,
    **kw,
):
    """
    Celery signal handler for task failures.

    Captures tasks whose execution ended in failure. Celery reports retry
    attempts through ``task_retry`` instead, so a ``task_failure`` signal is
    terminal even when the retry count is below ``max_retries`` (for example
    an exception outside ``autoretry_for``).
    """
    try:
        # Import here to avoid circular dependency at module load time
        from osidb.dls import write_to_dls

        # Get task instance and check if this is a permanent failure
        task = sender
        if not task:
            return

        # The signal does not carry the request on all Celery versions, so
        # fall back to the task's current request context.
        request = kw.get("request") or getattr(task, "request", None)
        current_retries = getattr(request, "retries", 0) if request else 0

        task_name = task.name if hasattr(task, "name") else str(sender)

        # SyncManager tasks report through SyncManager.failed(), which decides
        # whether the failure is permanent. Capturing every failed attempt here
        # would also store transient failures the manager will retry.
        if isinstance(task_name, str) and task_name.startswith("sync_manager."):
            return

        delivery_info = getattr(request, "delivery_info", None) or {} if request else {}
        original_queue = delivery_info.get("routing_key") or "default"

        # Get traceback string. einfo renders the full exception and
        # traceback; fall back to formatting the traceback object passed
        # by the signal when einfo is unavailable.
        if einfo is not None:
            traceback_str = str(einfo)
        elif isinstance(traceback, str):
            traceback_str = traceback
        elif traceback is not None:
            traceback_str = "".join(
                traceback_module.format_exception(type(exception), exception, traceback)
            )
        else:
            traceback_str = ""

        write_to_dls(
            task_id=task_id,
            task_name=task_name,
            args=args or (),
            kwargs=kwargs or {},
            exception=exception,
            traceback_str=traceback_str,
            original_queue=original_queue,
            retries=current_retries,
        )
    except Exception as e:
        # Don't let DLS failures break task failure handling
        logger.error(f"DLS signal handler failed: {e}")
