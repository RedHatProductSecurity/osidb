"""
Vendor-neutral OpenTelemetry setup.

No span redaction: traces go to the same RH-approved vendor we already
send logs to, under the same trust relationship, so holding them to a
stricter bar than logs isn't consistent, and it would leave every span
attribute (SQL, URLs, routes) hidden.

Gated on OSIDB_OTEL_ENABLED — completely inert when disabled.
Swap tracing vendors by changing OSIDB_OTEL_EXPORTER_OTLP_ENDPOINT alone.
"""

import logging
import os
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

# Global meter instance for OSIDB metrics
_meter = None
_metrics_configured = False
_celery_metrics_configured = False
# Celery signal receivers declared with the decorators below. Connections are
# only made by configure_celery_metrics(), so metrics stay inert until then.
_celery_signal_handlers: list[tuple[str, Callable[..., Any]]] = []
# Strong references to connected Celery signal receivers. Celery connects
# signal handlers with weak=True by default; retain explicit strong references
# and disconnect handles for the life of the worker process.
_celery_signal_receivers: list[tuple[object, object]] = []

ReceiverT = TypeVar("ReceiverT", bound=Callable[..., Any])


def _register_celery_signal(signal_name: str, receiver: ReceiverT) -> ReceiverT:
    _celery_signal_handlers.append((signal_name, receiver))
    return receiver


def on_task_prerun(receiver: ReceiverT) -> ReceiverT:
    """Declare a receiver for Celery's ``task_prerun`` signal."""
    return _register_celery_signal("task_prerun", receiver)


def on_task_postrun(receiver: ReceiverT) -> ReceiverT:
    """Declare a receiver for Celery's ``task_postrun`` signal."""
    return _register_celery_signal("task_postrun", receiver)


def on_task_failure(receiver: ReceiverT) -> ReceiverT:
    """Declare a receiver for Celery's ``task_failure`` signal."""
    return _register_celery_signal("task_failure", receiver)


class _TaskMetricsState:
    """Per-configuration state shared by the Celery signal receivers."""

    def __init__(self, task_duration: Any, task_counter: Any):
        self.start_times: dict[object, float] = {}
        self.start_lock = threading.Lock()
        self.task_duration = task_duration
        self.task_counter = task_counter


_task_metrics_state: _TaskMetricsState | None = None


@on_task_prerun
def _record_task_start(sender=None, task_id=None, task=None, **kwargs):
    """Record task start time."""
    metrics = _task_metrics_state
    if metrics is None:
        return

    with metrics.start_lock:
        metrics.start_times[task_id] = time.monotonic()


@on_task_postrun
def _record_task_success(
    sender=None, task_id=None, task=None, retval=None, state=None, **kwargs
):
    """Record task success metrics."""
    metrics = _task_metrics_state
    if metrics is None:
        return

    # task_postrun fires for every finished task, including failures
    # (task_failure records those separately) and retries (which are not
    # completed executions). Only count SUCCESS here to avoid double-counting
    # failures and mislabeling retries as successes.
    if state == "FAILURE":
        return
    if state != "SUCCESS":
        # Drop the start time for retries/rejected/ignored tasks so the
        # bookkeeping dict doesn't leak entries.
        with metrics.start_lock:
            metrics.start_times.pop(task_id, None)
        return

    _record_task_metrics(
        task_id,
        task,
        status="success",
        start_times=metrics.start_times,
        lock=metrics.start_lock,
        task_duration=metrics.task_duration,
        task_counter=metrics.task_counter,
    )


@on_task_failure
def _record_task_failure(
    sender=None, task_id=None, exception=None, task=None, **kwargs
):
    """Record task failure metrics."""
    metrics = _task_metrics_state
    if metrics is None:
        return

    # Celery sends task_failure with sender=task but no `task` kwarg.
    _record_task_metrics(
        task_id,
        task or sender,
        status="failure",
        start_times=metrics.start_times,
        lock=metrics.start_lock,
        task_duration=metrics.task_duration,
        task_counter=metrics.task_counter,
    )


class OtelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OSIDB_OTEL_")

    enabled: bool = False
    exporter_otlp_endpoint: str = ""
    service_name: str = "osidb"


def instrument_django():
    """
    Register Django's OTEL instrumentation.

    DjangoInstrumentor works by inserting itself into settings.MIDDLEWARE,
    which Django only reads once, when WSGIHandler is constructed. That
    construction happens in get_wsgi_application(), which (with
    preload_app=True) runs in the master process before post_fork. So this
    must be called before get_wsgi_application(), not from post_fork like
    the rest of telemetry setup (which needs to run per-worker instead).
    Safe to call before the real TracerProvider exists: OTEL's tracer is a
    lazy proxy that binds to whatever provider is configured later.
    """
    if not OtelSettings().enabled:
        return
    try:
        from opentelemetry.instrumentation.django import DjangoInstrumentor

        instrumentor = DjangoInstrumentor()
    except Exception:
        logger.exception("Failed to instrument DjangoInstrumentor")
        return
    safe_instrument(instrumentor)


def configure_telemetry():
    settings = OtelSettings()
    if not settings.enabled:
        return

    # Conservative default so flipping OSIDB_OTEL_ENABLED=true doesn't spike
    # ingestion volume before we've tuned a real ratio. Auto-instrumentation
    # emits one span per SQL query, so unsampled export gets noisy/expensive
    # fast. Env vars below still take precedence if set per-environment.
    os.environ.setdefault("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")
    os.environ.setdefault("OTEL_TRACES_SAMPLER_ARG", "0.1")

    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create({"service.name": settings.service_name})
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(endpoint=settings.exporter_otlp_endpoint)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)

    _configure_metrics(resource, settings)
    _instrument_all()
    logger.info("OpenTelemetry configured")


def _instrument_all():
    # Django is registered separately, pre-fork, by instrument_django().
    from opentelemetry.instrumentation.psycopg import PsycopgInstrumentor
    from opentelemetry.instrumentation.redis import RedisInstrumentor
    from opentelemetry.instrumentation.requests import RequestsInstrumentor

    for instrumentor_cls in (
        PsycopgInstrumentor,
        RequestsInstrumentor,
        RedisInstrumentor,
    ):
        safe_instrument(instrumentor_cls())


def safe_instrument(instrumentor):
    # Shared by instrument_django(), _instrument_all() and Celery's
    # worker-init hooks: register an instrumentor once, and never
    # let a broken/incompatible one take the process down.
    name = type(instrumentor).__name__
    try:
        if not instrumentor.is_instrumented_by_opentelemetry:
            instrumentor.instrument()
            logger.info("Instrumented %s", name)
    except Exception:
        logger.exception("Failed to instrument %s", name)


def _configure_metrics(resource, settings):
    """
    Configure OpenTelemetry Metrics SDK.

    Sets up MeterProvider with OTLP exporter to the same Datadog Agent
    endpoint used for traces. Metrics are exported periodically.
    """
    global _meter, _metrics_configured

    if _metrics_configured:
        return

    try:
        from opentelemetry import metrics
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import (
            OTLPMetricExporter,
        )
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

        # Configure OTLP metric exporter to same endpoint as traces
        metric_exporter = OTLPMetricExporter(endpoint=settings.exporter_otlp_endpoint)

        # Set up periodic export (default 60s interval)
        metric_reader = PeriodicExportingMetricReader(metric_exporter)

        # Create and set meter provider
        meter_provider = MeterProvider(
            resource=resource, metric_readers=[metric_reader]
        )
        metrics.set_meter_provider(meter_provider)

        # Create global meter for OSIDB
        _meter = metrics.get_meter(__name__)
        _metrics_configured = True

        logger.info("OpenTelemetry metrics configured")
    except Exception:
        logger.exception("Failed to configure OpenTelemetry metrics")


def get_meter():
    """Get the global OSIDB meter instance."""
    return _meter


def configure_celery_metrics():
    """
    Configure Celery task and queue metrics.

    This should be called from Celery worker initialization to set up:
    - Task duration and count metrics via Celery signals
    - Queue depth polling via Redis (observable gauge)
    - Worker active tasks gauge

    The dead-letter-store size metric (``celery.dls.size``) is owned by
    OSIDB-5518 and is intentionally not registered here.

    Safe to call even if metrics aren't configured -- becomes a no-op.
    """
    global _celery_metrics_configured, _task_metrics_state

    if not _metrics_configured or _meter is None:
        return

    if _celery_metrics_configured:
        return

    try:
        from celery import signals

        # --- Task-level instruments ---
        task_duration = _meter.create_histogram(
            name="celery.task.duration",
            description="Time taken to execute Celery tasks",
            unit="s",
        )
        task_counter = _meter.create_counter(
            name="celery.task.count",
            description="Total number of Celery tasks executed",
        )

        # --- Queue-depth gauge (polled on each metrics collection cycle) ---
        _meter.create_observable_gauge(
            name="celery.queue.length",
            description="Current number of tasks in each queue",
            callbacks=[_observe_queue_lengths],
        )

        # --- Worker active-tasks gauge ---
        _meter.create_observable_gauge(
            name="celery.worker.active_tasks",
            description="Number of tasks currently being executed by a worker",
            callbacks=[_observe_worker_active_tasks],
        )

        # Shared task state must exist before the declared receivers start
        # receiving signals.
        _task_metrics_state = _TaskMetricsState(task_duration, task_counter)

        for signal_name, receiver in _celery_signal_handlers:
            signal = getattr(signals, signal_name)
            signal.connect(receiver, weak=False)
            _celery_signal_receivers.append((signal, receiver))

        _celery_metrics_configured = True
        logger.info("Celery metrics configured")
    except Exception:
        logger.exception("Failed to configure Celery metrics")


def _record_task_metrics(
    task_id, task, status, start_times, lock, task_duration, task_counter
):
    """Record duration and count for a completed Celery task."""
    task_name = getattr(task, "name", None) or "unknown"
    delivery_info = getattr(getattr(task, "request", None), "delivery_info", None) or {}
    queue = delivery_info.get("routing_key") or "unknown"

    labels = {"task_name": task_name, "queue": queue, "status": status}
    task_counter.add(1, labels)

    with lock:
        start_time = start_times.pop(task_id, None)

    if start_time is not None:
        duration = time.monotonic() - start_time
        task_duration.record(duration, labels)


# ---------------------------------------------------------------------------
# Observable-gauge callbacks
# ---------------------------------------------------------------------------


def _observe_queue_lengths(_options=None):
    """
    Poll Redis for the length of every configured Celery queue.

    Covers the high/low priority queues (and legacy default/collectors/FIFO
    queues) whenever they are present in ``task_queues``. Returns Observation
    objects consumed by the SDK's metrics collection cycle (default every
    60 s).
    """
    from opentelemetry.metrics import Observation

    try:
        from celery import current_app
        from kombu import Queue as KombuQueue

        with current_app.broker_connection() as conn:
            redis_client = conn.channel().client

            queues = current_app.conf.task_queues or []
            if not isinstance(queues, (list, tuple)):
                # Celery also accepts a mapping of queue name -> options.
                queues = list(queues)

            for queue in queues:
                queue_name = queue.name if isinstance(queue, KombuQueue) else str(queue)
                try:
                    length = redis_client.llen(queue_name)
                    yield Observation(length, {"queue": queue_name})
                except Exception:
                    logger.exception("Failed to get length for queue %s", queue_name)
    except Exception:
        logger.exception("Failed to observe queue lengths")


def _observe_worker_active_tasks(_options=None):
    """
    Query the Celery inspect API for active tasks across workers.

    Note: inspect().active() issues a broadcast RPC that can time out if
    workers are very busy, so failures are logged and silently skipped.
    """
    from opentelemetry.metrics import Observation

    try:
        from celery import current_app

        inspector = current_app.control.inspect(timeout=2.0)
        active = inspector.active()

        if not active:
            return

        for worker_name, tasks in active.items():
            # Group tasks by their delivery routing key (queue)
            queue_counts = {}
            for task_info in tasks:
                queue = task_info.get("delivery_info", {}).get("routing_key", "unknown")
                queue_counts[queue] = queue_counts.get(queue, 0) + 1

            for queue, count in queue_counts.items():
                yield Observation(count, {"worker": worker_name, "queue": queue})
    except Exception:
        logger.exception("Failed to observe worker active tasks")
