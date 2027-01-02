import gc
from unittest.mock import MagicMock, patch

import pytest
from django.conf import settings

from osidb import telemetry

pytestmark = pytest.mark.unit


def _collect_queue_lengths(options=None):
    """Invoke the queue callback with the options OTel supplies in production."""
    from opentelemetry.metrics import CallbackOptions

    if options is None:
        options = CallbackOptions()
    return telemetry._observe_queue_lengths(options)


class TestInstrumentDjango:
    """
    instrument_django() must register before get_wsgi_application() builds
    WSGIHandler (which reads settings.MIDDLEWARE once, at construction
    time). Covers both preload_app=True (master builds the app before
    fork/post_fork runs) and preload_app=False (worker builds it after
    post_fork), since in both cases wsgi.py calls it ahead of
    get_wsgi_application().
    """

    def teardown_method(self):
        from opentelemetry.instrumentation.django import DjangoInstrumentor

        if DjangoInstrumentor().is_instrumented_by_opentelemetry:
            DjangoInstrumentor().uninstrument()

    def test_disabled_is_noop(self, monkeypatch):
        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "false")
        middleware_before = list(settings.MIDDLEWARE)
        telemetry.instrument_django()
        assert settings.MIDDLEWARE == middleware_before

    def test_enabled_registers_middleware_before_wsgi_app_exists(self, monkeypatch):
        # Simulates wsgi.py: instrument_django() must run, and must have an
        # effect on settings.MIDDLEWARE, before get_wsgi_application() (not
        # called here) would read it.
        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "true")
        telemetry.instrument_django()
        assert any("opentelemetry" in mw for mw in settings.MIDDLEWARE)


class TestCeleryWorkerTelemetry:
    @pytest.mark.parametrize(
        ("pool", "should_initialize"),
        [("gevent", True), ("prefork", False)],
    )
    def test_worker_init_only_initializes_gevent(
        self, monkeypatch, pool, should_initialize
    ):
        from grpc.experimental import gevent

        from config import celery as celery_config

        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "true")
        monkeypatch.setattr(gevent, "init_gevent", lambda: None)
        calls = []
        monkeypatch.setattr(
            celery_config,
            "_configure_worker_telemetry",
            lambda **kwargs: calls.append(True),
        )
        worker = type("Worker", (), {"pool_cls": pool})()
        celery_config.on_worker_init(sender=worker)
        assert bool(calls) is should_initialize

    def test_gevent_initializes_grpc_before_exporter(self, monkeypatch):
        from grpc.experimental import gevent

        from config import celery as celery_config

        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "true")
        calls = []
        monkeypatch.setattr(gevent, "init_gevent", lambda: calls.append("grpc"))
        monkeypatch.setattr(
            celery_config,
            "_configure_worker_telemetry",
            lambda **kwargs: calls.append("telemetry"),
        )
        worker = type("Worker", (), {"pool_cls": "gevent"})()
        celery_config.on_worker_init(sender=worker)
        assert calls == ["grpc", "telemetry"]

    def test_gevent_passes_worker_hostname_to_telemetry(self, monkeypatch):
        from grpc.experimental import gevent

        from config import celery as celery_config

        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "true")
        monkeypatch.setattr(gevent, "init_gevent", lambda: None)
        calls = []
        monkeypatch.setattr(
            celery_config,
            "_configure_worker_telemetry",
            lambda **kwargs: calls.append(kwargs),
        )
        worker = type(
            "Worker", (), {"pool_cls": "gevent", "hostname": "worker1@host"}
        )()

        celery_config.on_worker_init(sender=worker)

        assert calls == [{"worker_name": "worker1@host"}]

    def test_worker_process_init_configures_telemetry(self, monkeypatch):
        from config import celery as celery_config

        calls = []
        monkeypatch.setattr(
            celery_config,
            "_configure_worker_telemetry",
            lambda **kwargs: calls.append(True),
        )
        celery_config.on_worker_process_init()
        assert calls == [True]

    def test_disabled_worker_is_noop(self, monkeypatch):
        from config import celery as celery_config

        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "false")
        monkeypatch.setattr(
            celery_config,
            "configure_telemetry",
            lambda: pytest.fail("configured while disabled"),
        )
        celery_config.on_worker_process_init()

    def test_disabled_gevent_does_not_patch_grpc(self, monkeypatch):
        from grpc.experimental import gevent

        from config import celery as celery_config

        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "false")
        monkeypatch.setattr(
            gevent, "init_gevent", lambda: pytest.fail("patched gRPC while disabled")
        )
        worker = type("Worker", (), {"pool_cls": "gevent"})()
        celery_config.on_worker_init(sender=worker)


class TestPostForkTelemetryFailure:
    def test_post_fork_survives_configure_telemetry_failure(self, monkeypatch):
        import gunicorn_config

        monkeypatch.setattr(
            gunicorn_config,
            "configure_telemetry",
            lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        )

        class FakeLog:
            def __init__(self):
                self.exceptions = []

            def exception(self, msg, *args):
                self.exceptions.append(msg)

        worker = type("Worker", (), {"log": FakeLog()})()

        # Must not raise, worker startup should continue without telemetry.
        gunicorn_config.post_fork(server=None, worker=worker)

        assert worker.log.exceptions


class TestConfigureMetrics:
    """
    _configure_metrics() sets up a MeterProvider alongside the existing
    TracerProvider, exporting via OTLP to the same endpoint.
    """

    def setup_method(self):
        # Reset global metrics state between tests
        telemetry._meter = None
        telemetry._metrics_configured = False

    def teardown_method(self):
        telemetry._meter = None
        telemetry._metrics_configured = False

    @patch("opentelemetry.metrics.set_meter_provider")
    @patch("opentelemetry.metrics.get_meter")
    @patch("opentelemetry.sdk.metrics.MeterProvider")
    @patch("opentelemetry.sdk.metrics.export.PeriodicExportingMetricReader")
    @patch("opentelemetry.exporter.otlp.proto.grpc.metric_exporter.OTLPMetricExporter")
    def test_configure_metrics_sets_global_meter(
        self,
        mock_exporter,
        mock_reader,
        mock_meter_provider,
        mock_get_meter,
        mock_set_meter_provider,
    ):
        """After _configure_metrics(), a global meter is available."""
        from opentelemetry.sdk.resources import Resource

        resource = Resource.create({"service.name": "test"})
        settings = telemetry.OtelSettings(
            enabled=True,
            exporter_otlp_endpoint="http://localhost:4319",
        )

        telemetry._configure_metrics(resource, settings)

        mock_exporter.assert_called_once_with(endpoint=settings.exporter_otlp_endpoint)
        mock_reader.assert_called_once_with(mock_exporter.return_value)
        mock_meter_provider.assert_called_once_with(
            resource=resource, metric_readers=[mock_reader.return_value]
        )
        mock_set_meter_provider.assert_called_once_with(
            mock_meter_provider.return_value
        )
        mock_get_meter.assert_called_once_with(telemetry.__name__)
        assert telemetry._metrics_configured is True
        assert telemetry._meter is mock_get_meter.return_value

    @patch("opentelemetry.metrics.set_meter_provider")
    @patch("opentelemetry.metrics.get_meter")
    @patch("opentelemetry.sdk.metrics.MeterProvider")
    @patch("opentelemetry.sdk.metrics.export.PeriodicExportingMetricReader")
    @patch("opentelemetry.exporter.otlp.proto.grpc.metric_exporter.OTLPMetricExporter")
    def test_configure_metrics_is_idempotent(
        self,
        mock_exporter,
        mock_reader,
        mock_meter_provider,
        mock_get_meter,
        mock_set_meter_provider,
    ):
        """Calling _configure_metrics() twice does not reconfigure."""
        from opentelemetry.sdk.resources import Resource

        resource = Resource.create({"service.name": "test"})
        settings = telemetry.OtelSettings(
            enabled=True,
            exporter_otlp_endpoint="http://localhost:4319",
        )

        telemetry._configure_metrics(resource, settings)
        first_meter = telemetry._meter

        telemetry._configure_metrics(resource, settings)

        assert telemetry._meter is first_meter
        mock_exporter.assert_called_once()
        mock_reader.assert_called_once()
        mock_meter_provider.assert_called_once()
        mock_get_meter.assert_called_once()
        mock_set_meter_provider.assert_called_once()

    def test_configure_metrics_survives_import_error(self, monkeypatch):
        """If OTel metrics packages are broken, we log and continue."""
        from opentelemetry.sdk.resources import Resource

        resource = Resource.create({"service.name": "test"})
        settings = telemetry.OtelSettings(
            enabled=True,
            exporter_otlp_endpoint="http://localhost:4319",
        )

        # Simulate an import error inside _configure_metrics
        with patch.dict(
            "sys.modules",
            {"opentelemetry.exporter.otlp.proto.grpc.metric_exporter": None},
        ):
            telemetry._configure_metrics(resource, settings)

        # Should not have configured metrics
        assert telemetry._metrics_configured is False


class TestConfigureCeleryMetrics:
    """
    configure_celery_metrics() registers Celery signal handlers and creates
    metric instruments. Must be a no-op if metrics aren't set up.
    """

    def setup_method(self):
        self._disconnect_receivers()
        telemetry._meter = None
        telemetry._metrics_configured = False
        telemetry._celery_metrics_configured = False

    def teardown_method(self):
        self._disconnect_receivers()
        telemetry._meter = None
        telemetry._metrics_configured = False
        telemetry._celery_metrics_configured = False

    @staticmethod
    def _disconnect_receivers():
        for signal, receiver in telemetry._celery_signal_receivers:
            signal.disconnect(receiver)
        telemetry._celery_signal_receivers.clear()

    def _configure_with_mock_meter(self):
        mock_meter = MagicMock()
        telemetry._meter = mock_meter
        telemetry._metrics_configured = True
        telemetry.configure_celery_metrics()
        return mock_meter

    def test_noop_when_metrics_not_configured(self):
        """If _metrics_configured is False, configure_celery_metrics is a no-op."""
        # Should not raise
        telemetry.configure_celery_metrics()
        assert telemetry._celery_metrics_configured is False

    def test_creates_instruments_when_metrics_configured(self):
        """When metrics are configured, celery metrics creates all instruments."""
        mock_meter = self._configure_with_mock_meter()

        # Verify all instruments were created
        calls = {call[1]["name"] for call in mock_meter.create_histogram.call_args_list}
        assert "celery.task.duration" in calls

        calls = {call[1]["name"] for call in mock_meter.create_counter.call_args_list}
        assert "celery.task.count" in calls

        gauge_calls = {
            call[1]["name"]
            for call in mock_meter.create_observable_gauge.call_args_list
        }
        assert "celery.queue.length" in gauge_calls
        assert "celery.worker.active_tasks" in gauge_calls
        assert telemetry._celery_metrics_configured is True

    def test_configure_is_idempotent(self):
        """Calling configure_celery_metrics twice must not double-register."""
        mock_meter = self._configure_with_mock_meter()
        telemetry.configure_celery_metrics()

        assert mock_meter.create_histogram.call_count == 1
        assert len(telemetry._celery_signal_receivers) == 4

    def test_signal_handlers_survive_garbage_collection(self):
        """
        Celery connects receivers with weak=True by default. Our handlers are
        closures, so they must be connected with strong references or they
        would be collected as soon as configure_celery_metrics() returns.
        """
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value
        histogram = mock_meter.create_histogram.return_value

        gc.collect()

        task = MagicMock()
        task.name = "my.task"
        task.request.id = "task-1"
        task.request.delivery_info = {"routing_key": "high"}

        with patch("osidb.telemetry.time.monotonic", side_effect=[10.0, 10.25]):
            signals.task_prerun.send(sender=task, task_id="task-1", task=task)
            # task_success is sent only after the result backend accepts the
            # result; postrun follows it during normal successful execution.
            signals.task_success.send(sender=task, result=None)
            signals.task_postrun.send(
                sender=task, task_id="task-1", task=task, state="SUCCESS"
            )

        labels = {"task_name": "my.task", "queue": "high", "status": "success"}
        counter.add.assert_called_once_with(1, labels)
        histogram.record.assert_called_once_with(0.25, labels)

    def test_body_and_after_return_failures_are_counted_once(self):
        """A non-eager body failure plus an after_return failure is one outcome."""
        from celery import Celery
        from celery.app.trace import trace_task

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value
        histogram = mock_meter.create_histogram.return_value

        app = Celery("telemetry-double-failure", broker="memory://")

        class FailingAfterReturnTask(app.Task):
            def after_return(self, status, retval, task_id, args, kwargs, einfo):
                raise RuntimeError("after_return failed")

        @app.task(base=FailingAfterReturnTask, name="telemetry-double-failure.task")
        def task():
            raise ValueError("body failed")

        task_id = "task-double-failure"
        request = {
            "id": task_id,
            "task": task.name,
            "delivery_info": {"routing_key": "high"},
            "args": [],
            "kwargs": {},
            "retries": 0,
            "is_eager": False,
            "hostname": "test",
        }

        with (
            patch("osidb.telemetry.time.monotonic", side_effect=[10.0, 10.5]),
            pytest.warns(RuntimeWarning, match="Exception raised outside body"),
        ):
            trace_task(task, task_id, (), {}, request, app=app)

        labels = {
            "task_name": "telemetry-double-failure.task",
            "queue": "high",
            "status": "failure",
        }
        counter.add.assert_called_once_with(1, labels)
        histogram.record.assert_called_once_with(0.5, labels)

    def test_nested_eager_success_keeps_outer_success(self):
        """A nested eager execution must not clear the outer success marker."""
        from celery import Celery

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value

        app = Celery("telemetry-nested", broker="memory://")

        @app.task(name="telemetry-nested.inner")
        def inner():
            return 1

        class OuterTask(app.Task):
            def after_return(self, status, retval, task_id, args, kwargs, einfo):
                inner.apply()

        @app.task(base=OuterTask, name="telemetry-nested.outer")
        def outer():
            return 1

        assert outer.apply().get() == 1

        assert counter.add.call_count == 2
        assert {
            (call.args[1]["task_name"], call.args[1]["status"])
            for call in counter.add.call_args_list
        } == {
            ("telemetry-nested.inner", "success"),
            ("telemetry-nested.outer", "success"),
        }

    def test_failure_uses_sender_when_task_kwarg_missing(self):
        """Celery's task_failure signal sends sender=task but no task kwarg."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "low"}

        with patch("osidb.telemetry.time.monotonic", return_value=1.0):
            signals.task_prerun.send(sender=task, task_id="task-2", task=task)
        signals.task_failure.send(
            sender=task, task_id="task-2", exception=ValueError("boom")
        )
        signals.task_postrun.send(
            sender=task, task_id="task-2", task=task, state="FAILURE"
        )

        labels = {"task_name": "my.task", "queue": "low", "status": "failure"}
        counter.add.assert_called_once_with(1, labels)

    def test_failure_without_local_start_time_is_counted(self):
        """A prefork parent can report WorkerLostError for a child it did not run."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value
        histogram = mock_meter.create_histogram.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "high"}

        signals.task_failure.send(
            sender=task, task_id="task-parent", exception=ValueError("worker lost")
        )

        labels = {"task_name": "my.task", "queue": "high", "status": "failure"}
        counter.add.assert_called_once_with(1, labels)
        histogram.record.assert_not_called()

    def test_postrun_does_not_double_count_failures(self):
        """task_failure records the failure; postrun must skip it."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "default"}

        with patch("osidb.telemetry.time.monotonic", return_value=1.0):
            signals.task_prerun.send(sender=task, task_id="task-3", task=task)
        signals.task_failure.send(
            sender=task, task_id="task-3", exception=ValueError("boom")
        )
        signals.task_postrun.send(
            sender=task, task_id="task-3", task=task, state="FAILURE"
        )

        assert counter.add.call_count == 1
        assert counter.add.call_args[0][1]["status"] == "failure"

    def test_result_backend_failure_after_postrun_records_only_failure(self):
        """A result-storage error sends postrun(SUCCESS) before task_failure."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value
        histogram = mock_meter.create_histogram.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "default"}

        with patch("osidb.telemetry.time.monotonic", side_effect=[10.0, 10.5]):
            signals.task_prerun.send(sender=task, task_id="task-5", task=task)
            # The task body succeeded, so postrun carries SUCCESS, but result
            # storage failed before task_success could be sent. postrun is the
            # fallback finalizer and records the failure immediately.
            signals.task_postrun.send(
                sender=task, task_id="task-5", task=task, state="SUCCESS"
            )

            labels = {
                "task_name": "my.task",
                "queue": "default",
                "status": "failure",
            }
            counter.add.assert_called_once_with(1, labels)
            histogram.record.assert_called_once_with(0.5, labels)

            # Celery sends task_failure after postrun when storing the failure
            # succeeds; it must not count the same execution twice.
            signals.task_failure.send(
                sender=task, task_id="task-5", exception=ValueError("backend")
            )

        counter.add.assert_called_once_with(1, labels)
        histogram.record.assert_called_once_with(0.5, labels)

    def test_postrun_records_failure_when_failure_signal_is_not_sent(self):
        """A backend error while storing the failure can suppress task_failure."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value
        histogram = mock_meter.create_histogram.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "default"}

        with patch("osidb.telemetry.time.monotonic", side_effect=[10.0, 10.25]):
            signals.task_prerun.send(sender=task, task_id="task-6", task=task)
            # Celery writes the failure to the result backend before sending
            # task_failure; if that write raises, only postrun is delivered.
            signals.task_postrun.send(
                sender=task, task_id="task-6", task=task, state="FAILURE"
            )

        labels = {"task_name": "my.task", "queue": "default", "status": "failure"}
        counter.add.assert_called_once_with(1, labels)
        histogram.record.assert_called_once_with(0.25, labels)

    def test_postrun_fallback_does_not_suppress_next_task_failure(self):
        """The per-thread late-failure marker is reset by the next prerun."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "default"}

        with patch("osidb.telemetry.time.monotonic", return_value=1.0):
            signals.task_prerun.send(sender=task, task_id="task-7", task=task)
            signals.task_postrun.send(
                sender=task, task_id="task-7", task=task, state="SUCCESS"
            )
            signals.task_prerun.send(sender=task, task_id="task-8", task=task)
            signals.task_failure.send(
                sender=task, task_id="task-8", exception=ValueError("boom")
            )
            signals.task_postrun.send(
                sender=task, task_id="task-8", task=task, state="FAILURE"
            )

        assert counter.add.call_count == 2
        assert all(
            call.args[1]["status"] == "failure" for call in counter.add.call_args_list
        )

    def test_postrun_ignores_retries(self):
        """A retried task is not a completed execution; don't call it success."""
        from celery import signals

        mock_meter = self._configure_with_mock_meter()
        counter = mock_meter.create_counter.return_value

        task = MagicMock()
        task.name = "my.task"
        task.request.delivery_info = {"routing_key": "default"}

        with patch("osidb.telemetry.time.monotonic", return_value=1.0):
            signals.task_prerun.send(sender=task, task_id="task-4", task=task)
        signals.task_postrun.send(
            sender=task, task_id="task-4", task=task, state="RETRY"
        )

        counter.add.assert_not_called()


class TestRecordTaskMetrics:
    """
    _record_task_metrics records duration and count for completed tasks.
    """

    def test_records_count_and_duration(self):
        """Both counter and histogram are recorded with correct labels."""
        mock_counter = MagicMock()
        mock_histogram = MagicMock()
        start_times = {"task-123": 1000.0}
        lock = MagicMock()

        mock_task = MagicMock()
        mock_task.name = "my.task"
        mock_task.request.delivery_info = {"routing_key": "default"}

        with patch("osidb.telemetry.time") as mock_time:
            mock_time.monotonic.return_value = 1005.0

            telemetry._record_task_metrics(
                task_id="task-123",
                task=mock_task,
                status="success",
                start_times=start_times,
                lock=lock,
                task_duration=mock_histogram,
                task_counter=mock_counter,
            )

        expected_labels = {
            "task_name": "my.task",
            "queue": "default",
            "status": "success",
        }
        mock_counter.add.assert_called_once_with(1, expected_labels)
        mock_histogram.record.assert_called_once_with(5.0, expected_labels)

    def test_records_count_without_duration_when_no_start_time(self):
        """If start time is missing, only count is recorded (no duration)."""
        mock_counter = MagicMock()
        mock_histogram = MagicMock()
        start_times = {}  # No start time recorded
        lock = MagicMock()

        mock_task = MagicMock()
        mock_task.name = "my.task"
        mock_task.request.delivery_info = {"routing_key": "collectors"}

        telemetry._record_task_metrics(
            task_id="task-456",
            task=mock_task,
            status="failure",
            start_times=start_times,
            lock=lock,
            task_duration=mock_histogram,
            task_counter=mock_counter,
        )

        mock_counter.add.assert_called_once()
        mock_histogram.record.assert_not_called()

    def test_handles_missing_task_gracefully(self):
        """When task is None, uses 'unknown' for name and queue."""
        mock_counter = MagicMock()
        mock_histogram = MagicMock()
        start_times = {}
        lock = MagicMock()

        telemetry._record_task_metrics(
            task_id="task-789",
            task=None,
            status="failure",
            start_times=start_times,
            lock=lock,
            task_duration=mock_histogram,
            task_counter=mock_counter,
        )

        call_labels = mock_counter.add.call_args[0][1]
        assert call_labels["task_name"] == "unknown"
        assert call_labels["queue"] == "unknown"


class TestObserveQueueLengths:
    """
    _observe_queue_lengths yields Observation objects with queue depths
    from Kombu's Redis queue-size implementation.
    """

    def test_yields_observations_for_each_queue(self):
        """One Observation per configured queue with its Redis depth."""
        from kombu import Queue
        from opentelemetry.metrics import Observation

        mock_channel = MagicMock()
        mock_channel._size.side_effect = [5, 3]  # Two queues

        mock_conn = MagicMock()
        mock_conn.default_channel = mock_channel

        # Use real Queue objects so isinstance check passes
        queue_default = Queue("default", routing_key="default")
        queue_collectors = Queue("collectors", routing_key="collectors")

        mock_app = MagicMock()
        mock_app.broker_connection.return_value.__enter__.return_value = mock_conn
        mock_app.conf.task_queues = [queue_default, queue_collectors]

        with patch("celery.current_app", mock_app):
            observations = list(_collect_queue_lengths())

        assert len(observations) == 2
        assert observations[0] == Observation(5, {"queue": "default"})
        assert observations[1] == Observation(3, {"queue": "collectors"})

    def test_yields_observations_for_high_and_low_queues(self):
        """High/low priority queues are polled when configured."""
        from kombu import Queue
        from opentelemetry.metrics import Observation

        mock_channel = MagicMock()
        mock_channel._size.side_effect = [10, 4]

        mock_conn = MagicMock()
        mock_conn.default_channel = mock_channel

        mock_app = MagicMock()
        mock_app.broker_connection.return_value.__enter__.return_value = mock_conn
        mock_app.conf.task_queues = [
            Queue("high", routing_key="high"),
            Queue("low", routing_key="low"),
        ]

        with patch("celery.current_app", mock_app):
            observations = list(_collect_queue_lengths())

        assert observations == [
            Observation(10, {"queue": "high"}),
            Observation(4, {"queue": "low"}),
        ]

    def test_uses_kombu_size_to_include_priority_lists(self):
        """Kombu's _size() sums every priority list for the queue."""
        from kombu import Queue
        from opentelemetry.metrics import Observation

        mock_channel = MagicMock()
        mock_channel._size.return_value = 25

        mock_conn = MagicMock()
        mock_conn.default_channel = mock_channel

        mock_app = MagicMock()
        mock_app.broker_connection.return_value.__enter__.return_value = mock_conn
        mock_app.conf.task_queues = [Queue("high", routing_key="high")]

        with patch("celery.current_app", mock_app):
            observations = list(_collect_queue_lengths())

        assert observations == [Observation(25, {"queue": "high"})]
        mock_channel._size.assert_called_once_with("high")

    def test_uses_finite_redis_socket_timeouts(self):
        """The metrics-only broker connection must not block indefinitely."""
        mock_conn = MagicMock()
        mock_app = MagicMock()
        mock_app.broker_connection.return_value.__enter__.return_value = mock_conn
        mock_app.conf.task_queues = []

        with patch("celery.current_app", mock_app):
            observations = list(_collect_queue_lengths())

        assert observations == []
        transport_options = mock_app.broker_connection.call_args.kwargs[
            "transport_options"
        ]
        assert transport_options["socket_timeout"] == 5
        assert transport_options["socket_connect_timeout"] == 5
        assert transport_options["max_retries"] == 0
        assert transport_options["connect_retries_timeout"] == pytest.approx(
            10, abs=0.1
        )

    def test_callback_budget_bounds_socket_timeout(self):
        """Socket timeouts must fit within the OTel callback budget."""
        from opentelemetry.metrics import CallbackOptions

        mock_conn = MagicMock()
        mock_app = MagicMock()
        mock_app.broker_connection.return_value.__enter__.return_value = mock_conn
        mock_app.conf.task_queues = []
        options = CallbackOptions(timeout_millis=500)

        with (
            patch("osidb.telemetry.time") as mock_time,
            patch("celery.current_app", mock_app),
        ):
            mock_time.monotonic.return_value = 0.0
            observations = list(_collect_queue_lengths(options))

        assert observations == []
        assert mock_app.broker_connection.call_args.kwargs["transport_options"] == {
            "socket_timeout": 0.5,
            "socket_connect_timeout": 0.5,
            "max_retries": 0,
            "connect_retries_timeout": 0.5,
        }

    def test_stops_polling_when_callback_deadline_expires(self):
        """Do not start another Redis call after the callback budget is spent."""
        from kombu import Queue
        from opentelemetry.metrics import CallbackOptions

        mock_channel = MagicMock()
        mock_conn = MagicMock()
        mock_conn.default_channel = mock_channel

        mock_app = MagicMock()
        mock_app.broker_connection.return_value.__enter__.return_value = mock_conn
        mock_app.conf.task_queues = [Queue("high", routing_key="high")]
        options = CallbackOptions(timeout_millis=1000)

        with (
            patch("osidb.telemetry.time") as mock_time,
            patch("celery.current_app", mock_app),
        ):
            # deadline, pre-connect check, transport options, queue check.
            mock_time.monotonic.side_effect = [0.0, 0.0, 0.0, 1.0]
            observations = list(_collect_queue_lengths(options))

        assert observations == []
        mock_channel._size.assert_not_called()

    def test_survives_redis_error(self):
        """If Redis is unreachable, yields nothing and logs the error."""
        mock_app = MagicMock()
        mock_app.broker_connection.side_effect = Exception("Redis down")

        with patch("celery.current_app", mock_app):
            observations = list(_collect_queue_lengths())

        assert observations == []


class TestObserveWorkerActiveTasks:
    """The active-tasks gauge reads worker-local signal state only."""

    def setup_method(self):
        self._disconnect_receivers()
        telemetry._meter = None
        telemetry._metrics_configured = False
        telemetry._celery_metrics_configured = False
        telemetry._worker_name = None
        with telemetry._worker_active_lock:
            telemetry._worker_active_tasks.clear()
            telemetry._worker_active_task_ids.clear()

    def teardown_method(self):
        self._disconnect_receivers()
        telemetry._meter = None
        telemetry._metrics_configured = False
        telemetry._celery_metrics_configured = False
        telemetry._worker_name = None
        with telemetry._worker_active_lock:
            telemetry._worker_active_tasks.clear()
            telemetry._worker_active_task_ids.clear()

    @staticmethod
    def _disconnect_receivers():
        for signal, receiver in telemetry._celery_signal_receivers:
            signal.disconnect(receiver)
        telemetry._celery_signal_receivers.clear()

    @staticmethod
    def _configure(queues=("high", "low"), worker_name="worker1@host"):
        from kombu import Queue

        telemetry._meter = MagicMock()
        telemetry._metrics_configured = True

        mock_app = MagicMock()
        mock_app.amqp.queues.consume_from = {
            name: Queue(name, routing_key=name) for name in queues
        }
        with patch("celery.current_app", mock_app):
            telemetry.configure_celery_metrics(worker_name=worker_name)

    @staticmethod
    def _task(queue="high", worker="worker1@host"):
        task = MagicMock()
        task.name = "my.task"
        task.request.hostname = worker
        task.request.delivery_info = {} if queue is None else {"routing_key": queue}
        return task

    @staticmethod
    def _start(task_id, task):
        from celery import signals

        signals.task_prerun.send(sender=task, task_id=task_id, task=task)

    @staticmethod
    def _finish(task_id, task):
        from celery import signals

        signals.task_postrun.send(
            sender=task, task_id=task_id, task=task, state="SUCCESS"
        )

    @staticmethod
    def _observations():
        return list(telemetry._observe_worker_active_tasks())

    def test_idle_worker_emits_zero_for_consumed_queues(self):
        """Queues selected by the worker are visible before any task runs."""
        from opentelemetry.metrics import Observation

        self._configure()

        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "low"}),
        ]

    def test_idle_zero_uses_queue_routing_key(self):
        """Idle queue labels match the delivery routing key used for tasks."""
        from kombu import Queue
        from opentelemetry.metrics import Observation

        telemetry._meter = MagicMock()
        telemetry._metrics_configured = True
        mock_app = MagicMock()
        mock_app.amqp.queues.consume_from = {
            "jobs": Queue("jobs", routing_key="jobs.high")
        }
        with patch("celery.current_app", mock_app):
            telemetry.configure_celery_metrics(worker_name="worker1@host")

        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "jobs.high"})
        ]

    def test_counts_active_tasks_by_worker_and_queue(self):
        from opentelemetry.metrics import Observation

        self._configure()
        task_high_1 = self._task(queue="high")
        task_high_2 = self._task(queue="high")
        task_low = self._task(queue="low")

        self._start("task-1", task_high_1)
        self._start("task-2", task_high_2)
        self._start("task-3", task_low)

        assert self._observations() == [
            Observation(2, {"worker": "worker1@host", "queue": "high"}),
            Observation(1, {"worker": "worker1@host", "queue": "low"}),
        ]

    def test_postrun_decrements_and_cleans_task_id(self):
        from opentelemetry.metrics import Observation

        self._configure()
        task = self._task(queue="high")
        self._start("task-1", task)
        assert telemetry._worker_active_task_ids == {"task-1": ("worker1@host", "high")}

        self._finish("task-1", task)

        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "low"}),
        ]
        assert telemetry._worker_active_task_ids == {}

    def test_duplicate_postrun_does_not_make_count_negative(self):
        from opentelemetry.metrics import Observation

        self._configure()
        task = self._task(queue="high")
        self._start("task-1", task)
        self._finish("task-1", task)
        self._finish("task-1", task)

        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "low"}),
        ]
        assert telemetry._worker_active_task_ids == {}

    def test_unknown_queue_is_reported_and_returns_to_zero(self):
        from opentelemetry.metrics import Observation

        self._configure(queues=("high",))
        task = self._task(queue=None)

        self._start("task-1", task)
        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "high"}),
            Observation(1, {"worker": "worker1@host", "queue": "unknown"}),
        ]

        self._finish("task-1", task)
        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "unknown"}),
        ]

    def test_worker_label_falls_back_to_configured_worker(self):
        from opentelemetry.metrics import Observation

        self._configure()
        task = self._task(queue="high", worker=None)

        self._start("task-1", task)

        assert self._observations() == [
            Observation(1, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "low"}),
        ]

    def test_duplicate_prerun_does_not_leak_count(self):
        from opentelemetry.metrics import Observation

        self._configure()
        task = self._task(queue="high")

        self._start("task-1", task)
        self._start("task-1", task)
        assert self._observations() == [
            Observation(1, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "low"}),
        ]

        self._finish("task-1", task)
        assert self._observations() == [
            Observation(0, {"worker": "worker1@host", "queue": "high"}),
            Observation(0, {"worker": "worker1@host", "queue": "low"}),
        ]


class TestCeleryMetricsWiring:
    """
    Verify that config/celery.py's on_worker_process_init wires up
    configure_celery_metrics after configure_telemetry.
    """

    def test_worker_init_calls_configure_celery_metrics(self, monkeypatch):
        """
        on_worker_process_init should call configure_celery_metrics()
        after configure_telemetry() when OTel is enabled.
        """
        import config.celery as celery_config

        calls = []
        monkeypatch.setenv("OSIDB_OTEL_ENABLED", "true")
        monkeypatch.setattr(
            celery_config, "configure_telemetry", lambda: calls.append("telemetry")
        )
        monkeypatch.setattr(
            celery_config, "safe_instrument", lambda x: calls.append("celery_instr")
        )
        monkeypatch.setattr(
            celery_config,
            "configure_celery_metrics",
            lambda **kwargs: calls.append("celery_metrics"),
        )

        celery_config.on_worker_process_init()

        assert "telemetry" in calls
        assert "celery_metrics" in calls
        # celery_metrics must come after telemetry
        assert calls.index("telemetry") < calls.index("celery_metrics")
