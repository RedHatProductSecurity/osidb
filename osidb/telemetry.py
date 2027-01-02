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
from typing import TYPE_CHECKING, Any

from pydantic_settings import BaseSettings, SettingsConfigDict

if TYPE_CHECKING:
    from opentelemetry.metrics import CallbackOptions

logger = logging.getLogger(__name__)

# Global meter instance for OSIDB metrics
_meter = None
_metrics_configured = False
_celery_metrics_configured = False
# Keep Redis calls made by metrics callbacks bounded so a stalled broker
# cannot block the SDK's collection/export cycle indefinitely.
_CELERY_METRICS_REDIS_TIMEOUT_SECONDS = 5


# Worker-local active task counts, keyed by (worker, queue). Celery's inspect
# API broadcasts to every worker and waits for replies, which is too slow and
# unreliable for a metrics callback. Task signals update these counters in the
# worker process that is actually executing the task.
_worker_name: str | None = None
_worker_active_tasks: dict[tuple[str, str], int] = {}
_worker_active_task_ids: dict[str, tuple[str, str]] = {}
_worker_active_lock = threading.Lock()


def _callback_deadline(options: "CallbackOptions") -> float:
    """Return a monotonic deadline from OTel callback options."""
    return time.monotonic() + options.timeout_millis / 1000


def _remaining_seconds(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


def _task_queue(task: Any) -> str:
    """Return the routing queue label for a Celery task."""
    delivery_info = getattr(getattr(task, "request", None), "delivery_info", None)
    if not isinstance(delivery_info, dict):
        return "unknown"
    routing_key = delivery_info.get("routing_key")
    return routing_key if isinstance(routing_key, str) and routing_key else "unknown"


def _task_worker(task: Any) -> str:
    """Return the worker label for a Celery task."""
    hostname = getattr(getattr(task, "request", None), "hostname", None)
    if isinstance(hostname, str) and hostname:
        return hostname
    return _worker_name or "unknown"


def _decrement_active_task(key: tuple[str, str]) -> None:
    """Decrement a worker/queue counter. The caller must hold the lock."""
    _worker_active_tasks[key] = max(0, _worker_active_tasks.get(key, 0) - 1)


def _track_task_start(task_id: str | None, task: Any) -> None:
    """Increment the local active-task counter for a task execution."""
    if task_id is None:
        return

    key = (_task_worker(task), _task_queue(task))
    with _worker_active_lock:
        # A duplicate prerun for the same ID must not leak a count.
        previous_key = _worker_active_task_ids.get(task_id)
        if previous_key is not None:
            _decrement_active_task(previous_key)
        _worker_active_task_ids[task_id] = key
        _worker_active_tasks[key] = _worker_active_tasks.get(key, 0) + 1


def _track_task_end(task_id: str | None) -> None:
    """Decrement the local active-task counter for a finished execution."""
    if task_id is None:
        return

    with _worker_active_lock:
        key = _worker_active_task_ids.pop(task_id, None)
        if key is not None:
            _decrement_active_task(key)


def _initialize_worker_active_tasks(worker_name: str | None) -> None:
    """Reset local counters and seed zero values for consumed queues."""
    global _worker_name

    with _worker_active_lock:
        _worker_name = worker_name
        _worker_active_tasks.clear()
        _worker_active_task_ids.clear()
        if not worker_name:
            return

        # worker_init runs after Celery has applied the worker's -Q selection.
        from celery import current_app

        for queue_name, queue in current_app.amqp.queues.consume_from.items():
            # Active task labels come from delivery_info.routing_key, so seed
            # the same value when a queue's name and routing key differ.
            routing_key = getattr(queue, "routing_key", None) or queue_name
            if isinstance(routing_key, str) and routing_key:
                _worker_active_tasks[(worker_name, routing_key)] = 0


def _metrics_transport_options(deadline: float) -> dict[str, float | int]:
    """Bound connection setup and each socket operation by the deadline."""
    remaining = max(0.001, _remaining_seconds(deadline))
    timeout = min(_CELERY_METRICS_REDIS_TIMEOUT_SECONDS, remaining)
    return {
        "socket_timeout": timeout,
        "socket_connect_timeout": timeout,
        # Kombu's default_channel otherwise uses its own retry loop, which
        # does not inherit the callback budget from the socket timeouts.
        "max_retries": 0,
        "connect_retries_timeout": remaining,
    }


# Strong references to Celery signal receivers. Celery connects signal
# handlers with weak=True by default, so closures created inside
# configure_celery_metrics() would be garbage-collected as soon as the
# function returns and no task metrics would ever be recorded.
_celery_signal_receivers: list[tuple[object, object]] = []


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


def configure_celery_metrics(worker_name: str | None = None):
    """
    Configure Celery task and queue metrics.

    This should be called from Celery worker initialization to set up:
    - Task duration and count metrics via Celery signals
    - Queue depth polling via Redis (observable gauge)
    - Worker active tasks gauge

    Safe to call even if metrics aren't configured -- becomes a no-op.
    """
    global _celery_metrics_configured

    if not _metrics_configured or _meter is None:
        return

    if _celery_metrics_configured:
        return

    try:
        from celery import signals

        _initialize_worker_active_tasks(worker_name)

        # Per-execution state (thread-safe). Start times and pending successes are
        # keyed by task ID so nested eager executions cannot clear each other's
        # state. Entries are removed by the terminal signal or postrun fallback.
        task_start_times = {}
        successful_task_ids = set()
        task_start_lock = threading.Lock()
        # Result-backend failures can deliver task_failure after postrun. A
        # per-thread (and, with gevent's monkey-patching, per-greenlet) marker
        # lets the late signal recognize that postrun already recorded the
        # execution without keeping an unbounded set of task IDs.
        task_signal_state = threading.local()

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

        def on_task_prerun(sender=None, task_id=None, task=None, **kwargs):
            """Record task start time and increment local active tasks."""
            _track_task_start(task_id, task or sender)
            task_signal_state.postrun_finalized_task_id = None
            # Clear only this execution's recorded-failure marker. A nested
            # eager task must not erase the marker of an outer execution.
            if getattr(task_signal_state, "failure_recorded_task_id", None) == task_id:
                task_signal_state.failure_recorded_task_id = None
            with task_start_lock:
                successful_task_ids.discard(task_id)
                task_start_times[task_id] = time.monotonic()

        def on_task_success(sender=None, result=None, **kwargs):
            """Remember that Celery stored the result successfully."""
            # task_success does not carry task_id; the sender is the task and
            # its request context holds the ID of the execution that succeeded.
            # Defer recording until postrun so a missing success signal (for
            # example because result storage failed) becomes a failure.
            task_id = kwargs.get("task_id")
            if task_id is None:
                task_id = getattr(getattr(sender, "request", None), "id", None)
            with task_start_lock:
                successful_task_ids.add(task_id)

        def on_task_postrun(
            sender=None, task_id=None, task=None, retval=None, state=None, **kwargs
        ):
            """Record the final outcome of a task execution exactly once."""
            _track_task_end(task_id)
            with task_start_lock:
                start_pending = task_id in task_start_times
                success_signaled = task_id in successful_task_ids
                successful_task_ids.discard(task_id)

            failure_recorded = (
                getattr(task_signal_state, "failure_recorded_task_id", None) == task_id
            )
            if failure_recorded:
                # task_failure already recorded this execution. Arm the
                # late-failure marker so another task_failure for the same
                # execution cannot count it again.
                task_signal_state.failure_recorded_task_id = None
                task_signal_state.postrun_finalized_task_id = task_id
                return

            if not start_pending and not success_signaled:
                # Nothing to finalize.
                return

            if state in {"RETRY", "IGNORED", "REJECTED"}:
                # Retries and ignored/rejected tasks are not completed
                # executions, but their start times must still be released.
                with task_start_lock:
                    task_start_times.pop(task_id, None)
                task_signal_state.postrun_finalized_task_id = None
                return

            if state == "SUCCESS" and success_signaled:
                status = "success"
            else:
                # A SUCCESS postrun without task_success means result storage
                # failed before Celery could report the task as successful.
                status = "failure"

            # Mark the execution before recording so a task_failure delivered
            # after postrun cannot count it a second time.
            task_signal_state.postrun_finalized_task_id = task_id
            _record_task_metrics(
                task_id,
                task or sender,
                status=status,
                start_times=task_start_times,
                lock=task_start_lock,
                task_duration=task_duration,
                task_counter=task_counter,
            )

        def on_task_failure(
            sender=None, task_id=None, exception=None, task=None, **kwargs
        ):
            """Record task failure metrics."""
            # Celery sends task_failure with sender=task but no `task` kwarg.
            finalized_task_id = getattr(
                task_signal_state, "postrun_finalized_task_id", None
            )
            task_signal_state.postrun_finalized_task_id = None
            with task_start_lock:
                successful_task_ids.discard(task_id)
            if finalized_task_id is not None and finalized_task_id == task_id:
                # postrun already recorded this execution's final status; the
                # late task_failure must not count it twice.
                return
            # A failure can also arrive without a local start time, for
            # example when a prefork parent reports WorkerLostError for a
            # child. Count it even though no duration is available.
            _record_task_metrics(
                task_id,
                task or sender,
                status="failure",
                start_times=task_start_times,
                lock=task_start_lock,
                task_duration=task_duration,
                task_counter=task_counter,
            )
            # Remember that this execution's failure was recorded before
            # postrun so postrun can suppress a duplicate terminal record.
            task_signal_state.failure_recorded_task_id = task_id

        # Celery's Signal.connect() defaults to weak=True; these handlers are
        # local closures, so weak references would let them be garbage
        # collected immediately. Keep strong references (weak=False plus the
        # module-level list) so the handlers stay connected for the life of
        # the worker process.
        for signal, receiver in (
            (signals.task_prerun, on_task_prerun),
            (signals.task_success, on_task_success),
            (signals.task_postrun, on_task_postrun),
            (signals.task_failure, on_task_failure),
        ):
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


def _observe_queue_lengths(options: "CallbackOptions"):
    """
    Poll Redis for the length of every configured Celery queue.

    Covers the high/low priority queues (and legacy default/collectors/FIFO
    queues) whenever they are present in ``task_queues``. Returns Observation
    objects consumed by the SDK's metrics collection cycle (default every
    60 s).
    """
    from opentelemetry.metrics import Observation

    deadline = _callback_deadline(options)

    try:
        from celery import current_app
        from kombu import Queue as KombuQueue

        if _remaining_seconds(deadline) <= 0:
            return

        # Keep the timeout override local to this metrics connection so normal
        # broker traffic is unaffected. Kombu copies these transport options
        # to the Redis channel's socket settings.
        with current_app.broker_connection(
            transport_options=_metrics_transport_options(deadline)
        ) as conn:
            channel = conn.default_channel

            queues = current_app.conf.task_queues or []
            if not isinstance(queues, (list, tuple)):
                # Celery also accepts a mapping of queue name -> options.
                queues = list(queues)

            for queue in queues:
                if _remaining_seconds(deadline) <= 0:
                    logger.warning("Queue length collection exceeded its deadline")
                    return

                queue_name = queue.name if isinstance(queue, KombuQueue) else str(queue)
                try:
                    # Kombu's Redis _size() sums all priority lists for the
                    # queue in one pipelined call.
                    yield Observation(channel._size(queue_name), {"queue": queue_name})
                except Exception:
                    logger.exception("Failed to get length for queue %s", queue_name)
    except Exception:
        logger.exception("Failed to observe queue lengths")


def _observe_worker_active_tasks(_options=None):
    """Yield active task counts from this worker's local signal state."""
    from opentelemetry.metrics import Observation

    with _worker_active_lock:
        active_tasks = list(_worker_active_tasks.items())

    for (worker_name, queue), count in sorted(active_tasks):
        yield Observation(count, {"worker": worker_name, "queue": queue})
