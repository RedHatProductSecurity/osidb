"""
Tests for the Dead Letter Store (DLS) module - Core functionality.
"""

import json
from datetime import UTC, datetime
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from django.core.management import call_command
from django.test import TestCase
from freezegun import freeze_time

from config.celery import on_task_failure
from osidb.dls import (
    DLS_KEY_PREFIX,
    DLS_REDIS_TIMEOUT_SECONDS,
    DLSSettings,
    delete_dls_entry,
    get_dls_entry,
    get_dls_entry_summary,
    get_dls_size,
    get_redis_client,
    list_dls_entries,
    register_dls_metrics,
    write_to_dls,
)
from osidb.sync_manager import JiraTaskSyncManager, SyncManager
from osidb.tests.factories import FlawFactory

pytestmark = pytest.mark.unit


class TestDLSWriteAndRead(TestCase):
    """Test DLS write and read operations."""

    def setUp(self):
        """Clear all DLS entries before each test."""
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def tearDown(self):
        """Clear all DLS entries after each test."""
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    @freeze_time(datetime(2025, 7, 1))
    def test_write_and_read_basic_entry(self):
        """Test writing a basic DLS entry and reading it back."""
        exception = RuntimeError("Test failure")
        write_to_dls(
            task_id="test-task-123",
            task_name="myapp.tasks.my_task",
            args=("arg1", "arg2"),
            kwargs={"key": "value"},
            exception=exception,
            traceback_str="Traceback ...\nRuntimeError: Test failure",
            original_queue="default",
            retries=3,
        )

        key = f"{DLS_KEY_PREFIX}:myapp.tasks.my_task:test-task-123"
        entry = get_dls_entry(key)

        assert entry is not None
        assert entry["task_id"] == "test-task-123"
        assert entry["task_name"] == "myapp.tasks.my_task"
        assert entry["args"] == ["arg1", "arg2"]
        assert entry["kwargs"] == {"key": "value"}
        assert entry["exception"]["type"] == "RuntimeError"
        assert entry["exception"]["message"] == "Test failure"
        assert entry["traceback"] == "Traceback ...\nRuntimeError: Test failure"
        assert entry["original_queue"] == "default"
        assert entry["retries"] == 3
        assert "failed_at" in entry

    @freeze_time(datetime(2025, 7, 1))
    def test_write_entry_with_sync_manager_metadata(self):
        """Test writing a DLS entry with sync manager extra fields."""
        exception = RuntimeError("Sync failed")
        write_to_dls(
            task_id="sync-task-456",
            task_name="BZTrackerDownloadManager",
            args=("tracker-123",),
            kwargs={},
            exception=exception,
            traceback_str="Traceback ...",
            original_queue="default",
            retries=6,
            sync_id="tracker-123",
            manager_name="BZTrackerDownloadManager",
            consecutive_failures=6,
        )

        key = f"{DLS_KEY_PREFIX}:BZTrackerDownloadManager:sync-task-456"
        entry = get_dls_entry(key)

        assert entry is not None
        assert entry["sync_id"] == "tracker-123"
        assert entry["manager_name"] == "BZTrackerDownloadManager"
        assert entry["consecutive_failures"] == 6

    def test_get_nonexistent_entry(self):
        """Test reading a DLS entry that doesn't exist."""
        entry = get_dls_entry("dls:nonexistent:key")
        assert entry is None


class TestDLSListAndSize(TestCase):
    """Test DLS list and size operations."""

    def setUp(self):
        """Clear and populate DLS with test entries."""
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

        # Create test entries
        for i in range(3):
            write_to_dls(
                task_id=f"task-{i}",
                task_name=f"myapp.tasks.task_{i}",
                args=(f"arg-{i}",),
                kwargs={},
                exception=RuntimeError(f"Error {i}"),
                traceback_str=f"Traceback {i}",
                original_queue="default",
                retries=i,
            )

    def tearDown(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def test_list_all_entries(self):
        """Test listing all DLS entries."""
        keys = list_dls_entries()
        assert len(keys) == 3

    def test_list_with_pattern(self):
        """Test listing DLS entries with a pattern filter."""
        keys = list_dls_entries(f"{DLS_KEY_PREFIX}:myapp.tasks.task_1:*")
        assert len(keys) == 1

    def test_get_dls_size(self):
        """Test getting the total DLS size."""
        size = get_dls_size()
        assert size == 3

    def test_list_uses_scan_iter(self):
        """Test that listing uses a cursor scan instead of blocking KEYS."""
        client = MagicMock()
        client.scan_iter.return_value = iter(["dls:task-b", "dls:task-a"])

        with patch("osidb.dls.get_redis_client", return_value=client):
            assert list_dls_entries() == ["dls:task-a", "dls:task-b"]

        client.scan_iter.assert_called_once_with(match=f"{DLS_KEY_PREFIX}:*")
        client.keys.assert_not_called()

    def test_size_uses_scan_iter(self):
        """Test that the size metric counts with a cursor scan."""
        client = MagicMock()
        client.scan_iter.return_value = iter(["dls:task-a", "dls:task-b"])

        with patch("osidb.dls.get_redis_client", return_value=client):
            assert get_dls_size() == 2

        client.scan_iter.assert_called_once_with(match=f"{DLS_KEY_PREFIX}:*")
        client.keys.assert_not_called()

    def test_list_rejects_pattern_outside_dls_namespace(self):
        """Test that a direct caller cannot enumerate arbitrary Redis keys."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            assert list_dls_entries("*") == []
            mock_client.assert_not_called()

    def test_size_rejects_pattern_outside_dls_namespace(self):
        """Test that size cannot enumerate arbitrary Redis keys."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            assert get_dls_size("*") == 0
            mock_client.assert_not_called()


class TestDLSDelete(TestCase):
    """Test DLS delete operations."""

    def setUp(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def tearDown(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def test_delete_existing_entry(self):
        """Test deleting a DLS entry that exists."""
        write_to_dls(
            task_id="delete-me",
            task_name="myapp.tasks.delete_test",
            args=(),
            kwargs={},
            exception=RuntimeError("Error"),
            traceback_str="",
            original_queue="default",
            retries=0,
        )

        key = f"{DLS_KEY_PREFIX}:myapp.tasks.delete_test:delete-me"
        assert get_dls_entry(key) is not None

        result = delete_dls_entry(key)
        assert result is True
        assert get_dls_entry(key) is None

    def test_delete_nonexistent_entry(self):
        """Test deleting a DLS entry that doesn't exist."""
        result = delete_dls_entry("dls:nonexistent:key")
        assert result is False

    def test_delete_refuses_key_outside_dls_namespace(self):
        """A direct caller must not be able to delete arbitrary Redis keys."""
        client = get_redis_client()
        key = "osidb-dls-test:foreign-key"
        client.set(key, "keep-me")
        try:
            assert delete_dls_entry(key) is False
            assert client.get(key) == "keep-me"
        finally:
            client.delete(key)

    def test_get_refuses_key_outside_dls_namespace(self):
        """A direct caller must not read arbitrary Redis keys through DLS."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            assert get_dls_entry("osidb-dls-test:foreign-key") is None
            mock_client.assert_not_called()


class TestDLSEntrySummary(TestCase):
    """Test DLS entry summary."""

    def setUp(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def tearDown(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    @freeze_time(datetime(2025, 7, 1))
    def test_entry_summary(self):
        """Test getting a summary of a DLS entry."""
        write_to_dls(
            task_id="summary-test",
            task_name="myapp.tasks.summary_task",
            args=(),
            kwargs={},
            exception=RuntimeError("Summary error"),
            traceback_str="",
            original_queue="default",
            retries=2,
            sync_id="sync-123",
            manager_name="TestManager",
        )

        key = f"{DLS_KEY_PREFIX}:myapp.tasks.summary_task:summary-test"
        summary = get_dls_entry_summary(key)

        assert summary is not None
        assert summary["key"] == key
        assert summary["task_name"] == "myapp.tasks.summary_task"
        assert summary["task_id"] == "summary-test"
        assert summary["exception_type"] == "RuntimeError"
        assert "Summary error" in summary["exception_message"]
        assert summary["retries"] == 2
        assert summary["sync_id"] == "sync-123"
        assert summary["manager_name"] == "TestManager"

    def test_summary_nonexistent(self):
        """Test getting a summary of a nonexistent entry."""
        summary = get_dls_entry_summary("dls:nonexistent:key")
        assert summary is None


class TestDLSSettings:
    def test_ttl_defaults_to_seven_days(self, monkeypatch):
        monkeypatch.delenv("OSIDB_DLS_TTL_SECONDS", raising=False)

        assert DLSSettings().ttl_seconds == 604800

    def test_ttl_can_be_set_via_environment(self, monkeypatch):
        monkeypatch.setenv("OSIDB_DLS_TTL_SECONDS", "123")

        assert DLSSettings().ttl_seconds == 123


class TestDLSTTL(TestCase):
    """Test that DLS entries have TTL set."""

    def setUp(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def tearDown(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def test_entry_has_ttl(self):
        """Test that a DLS entry has TTL set on the Redis key."""
        write_to_dls(
            task_id="ttl-test",
            task_name="myapp.tasks.ttl_task",
            args=(),
            kwargs={},
            exception=RuntimeError("TTL test"),
            traceback_str="",
            original_queue="default",
            retries=0,
        )

        key = f"{DLS_KEY_PREFIX}:myapp.tasks.ttl_task:ttl-test"
        client = get_redis_client()
        ttl = client.ttl(key)

        # TTL should be positive (default 604800s = 7 days)
        assert ttl > 0


class TestDLSResiliency(TestCase):
    """Test that DLS operations handle errors gracefully."""

    def test_write_with_redis_failure(self):
        """Test that write_to_dls doesn't raise on Redis failure."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            mock_client.side_effect = Exception("Redis unavailable")

            # Should not raise
            write_to_dls(
                task_id="fail-test",
                task_name="myapp.tasks.fail_task",
                args=(),
                kwargs={},
                exception=RuntimeError("Error"),
                traceback_str="",
                original_queue="default",
                retries=0,
            )

    def test_list_with_redis_failure(self):
        """Test that list_dls_entries returns empty on Redis failure."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            mock_client.side_effect = Exception("Redis unavailable")

            result = list_dls_entries()
            assert result == []

    def test_get_with_redis_failure(self):
        """Test that get_dls_entry returns None on Redis failure."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            mock_client.side_effect = Exception("Redis unavailable")

            result = get_dls_entry("dls:test:key")
            assert result is None

    def test_delete_with_redis_failure(self):
        """Test that delete_dls_entry returns False on Redis failure."""
        with patch("osidb.dls.get_redis_client") as mock_client:
            mock_client.side_effect = Exception("Redis unavailable")

            result = delete_dls_entry("dls:test:key")
            assert result is False

    @patch("osidb.dls.redis.from_url")
    def test_redis_client_uses_finite_timeouts(self, mock_from_url):
        """Redis must not be allowed to block failure handling indefinitely."""
        get_redis_client()

        kwargs = mock_from_url.call_args.kwargs
        assert kwargs["socket_connect_timeout"] == DLS_REDIS_TIMEOUT_SECONDS
        assert kwargs["socket_timeout"] == DLS_REDIS_TIMEOUT_SECONDS
        assert kwargs["socket_connect_timeout"] > 0
        assert kwargs["socket_timeout"] > 0


class TestSyncManagerDLSIntegration(TestCase):
    """Test that SyncManager.failed() writes to DLS when permanently failed."""

    def setUp(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def tearDown(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    @freeze_time(datetime(2025, 7, 1))
    def test_permanent_failure_writes_to_dls(self):
        """Test that a permanent failure writes to DLS."""
        flaw = FlawFactory(embargoed=False)
        SyncManager.objects.create(name=SyncManager.__name__, sync_id=flaw.uuid)

        test_exception = RuntimeError("Permanent test failure")
        with pytest.raises(RuntimeError, match="Permanent test failure"):
            SyncManager.failed(flaw.uuid, test_exception, permanent=True)

        # Check DLS for entry
        keys = list_dls_entries(f"{DLS_KEY_PREFIX}:SyncManager:*")
        assert len(keys) == 1

        entry = get_dls_entry(keys[0])
        assert entry is not None
        assert entry["task_name"] == "SyncManager"
        assert entry["sync_id"] == str(flaw.uuid)
        assert entry["manager_name"] == "SyncManager"
        assert entry["exception"]["type"] == "RuntimeError"
        assert entry["exception"]["message"] == "Permanent test failure"
        # No invocation context was supplied, so the entry must not pretend
        # to be replayable with fabricated args.
        assert entry["args"] == []
        assert entry["kwargs"] == {}
        assert entry["replayable"] is False

    @freeze_time(datetime(2025, 7, 1))
    def test_permanent_failure_preserves_task_invocation_context(self):
        """A real sync task failure records its registered name and context."""
        flaw = FlawFactory(embargoed=False)
        JiraTaskSyncManager.objects.create(
            name=JiraTaskSyncManager.__name__, sync_id=flaw.uuid
        )

        test_exception = RuntimeError("Permanent sync failure")
        with pytest.raises(RuntimeError, match="Permanent sync failure"):
            JiraTaskSyncManager.failed(
                flaw.uuid,
                test_exception,
                permanent=True,
                task_args=[str(flaw.uuid)],
                task_kwargs={"object_id": str(flaw.uuid), "force": True},
            )

        keys = list_dls_entries(f"{DLS_KEY_PREFIX}:sync_manager.jira_task_sync:*")
        assert len(keys) == 1

        entry = get_dls_entry(keys[0])
        assert entry is not None
        assert entry["task_name"] == "sync_manager.jira_task_sync"
        assert entry["manager_name"] == "JiraTaskSyncManager"
        assert entry["args"] == [str(flaw.uuid)]
        assert entry["kwargs"] == {"object_id": str(flaw.uuid), "force": True}
        assert entry["replayable"] is True

    @freeze_time(datetime(2025, 7, 1))
    def test_temporary_failure_does_not_write_to_dls(self):
        """Test that a temporary failure does NOT write to DLS."""
        flaw = FlawFactory(embargoed=False)
        SyncManager.objects.create(name=SyncManager.__name__, sync_id=flaw.uuid)

        test_exception = RuntimeError("Temporary failure")
        with pytest.raises(RuntimeError, match="Temporary failure"):
            SyncManager.failed(flaw.uuid, test_exception, permanent=False)

        # Should not have any DLS entries
        keys = list_dls_entries(f"{DLS_KEY_PREFIX}:SyncManager:*")
        assert len(keys) == 0

    @freeze_time(datetime(2025, 7, 1))
    def test_max_consecutive_failures_writes_to_dls(self):
        """Test that exceeding MAX_CONSECUTIVE_FAILURES writes to DLS."""
        flaw = FlawFactory(embargoed=False)
        SyncManager.objects.create(
            name=SyncManager.__name__,
            sync_id=flaw.uuid,
            last_consecutive_failures=SyncManager.MAX_CONSECUTIVE_FAILURES,
        )

        test_exception = RuntimeError("Max failures exceeded")
        with pytest.raises(RuntimeError, match="Max failures exceeded"):
            SyncManager.failed(flaw.uuid, test_exception)

        # Should have a DLS entry because consecutive failures >= threshold
        keys = list_dls_entries(f"{DLS_KEY_PREFIX}:SyncManager:*")
        assert len(keys) == 1

        entry = get_dls_entry(keys[0])
        assert entry["consecutive_failures"] == SyncManager.MAX_CONSECUTIVE_FAILURES + 1


class TestDLSManagementCommand(TestCase):
    """Test the DLS management command - basic operations."""

    def setUp(self):
        """Clear DLS and create test entries."""
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def tearDown(self):
        try:
            client = get_redis_client()
            keys = client.keys(f"{DLS_KEY_PREFIX}:*")
            if keys:
                client.delete(*keys)
        except Exception:
            pass

    def _create_test_entries(self, count=3):
        """Helper to create test DLS entries."""
        for i in range(count):
            write_to_dls(
                task_id=f"cmd-task-{i}",
                task_name=f"myapp.tasks.cmd_task_{i}",
                args=(f"arg-{i}",),
                kwargs={"key": f"value-{i}"},
                exception=RuntimeError(f"Command test error {i}"),
                traceback_str=f"Traceback for task {i}",
                original_queue="default",
                retries=i,
            )

    def test_list_command(self):
        """Test the list subcommand."""
        self._create_test_entries()
        out = StringIO()
        call_command("dls", "list", stdout=out)
        output = out.getvalue()
        assert "Found 3 DLS entries" in output

    def test_list_command_empty(self):
        """Test the list subcommand with no entries."""
        out = StringIO()
        call_command("dls", "list", stdout=out)
        output = out.getvalue()
        assert "No DLS entries found" in output

    def test_list_command_json_empty(self):
        """Test that an empty JSON listing is valid JSON."""
        out = StringIO()
        call_command("dls", "list", "--json", stdout=out)
        assert json.loads(out.getvalue()) == []

    def test_list_command_json(self):
        """Test the list subcommand with JSON output."""
        self._create_test_entries()
        out = StringIO()
        call_command("dls", "list", "--json", stdout=out)
        output = out.getvalue()
        data = json.loads(output)
        assert len(data) == 3

    def test_inspect_command(self):
        """Test the inspect subcommand."""
        self._create_test_entries(1)
        key = f"{DLS_KEY_PREFIX}:myapp.tasks.cmd_task_0:cmd-task-0"
        out = StringIO()
        call_command("dls", "inspect", key, stdout=out)
        output = out.getvalue()
        assert "cmd-task-0" in output
        assert "myapp.tasks.cmd_task_0" in output

    def test_inspect_command_json(self):
        """Test the inspect subcommand with JSON output."""
        self._create_test_entries(1)
        key = f"{DLS_KEY_PREFIX}:myapp.tasks.cmd_task_0:cmd-task-0"
        out = StringIO()
        call_command("dls", "inspect", key, "--json", stdout=out)
        output = out.getvalue()
        data = json.loads(output)
        assert data["task_id"] == "cmd-task-0"

    def test_inspect_nonexistent(self):
        """Test inspect of a nonexistent entry."""
        with pytest.raises(SystemExit):
            call_command("dls", "inspect", "dls:nonexistent:key", stderr=StringIO())

    def test_size_command(self):
        """Test the size subcommand."""
        self._create_test_entries(5)
        out = StringIO()
        call_command("dls", "size", stdout=out)
        output = out.getvalue()
        assert "5" in output

    def test_clear_command(self):
        """Test the clear subcommand."""
        self._create_test_entries()
        out = StringIO()
        call_command("dls", "clear", "--confirm", stdout=out)
        output = out.getvalue()
        assert "Deleted 3/3" in output
        assert get_dls_size() == 0

    def test_clear_rejects_pattern_outside_dls_namespace(self):
        """clear --pattern '*' must never delete non-DLS Redis keys."""
        client = get_redis_client()
        key = "osidb-dls-test:foreign-key"
        client.set(key, "keep-me")
        try:
            with pytest.raises(SystemExit):
                call_command(
                    "dls",
                    "clear",
                    "--pattern",
                    "*",
                    "--confirm",
                    stderr=StringIO(),
                )
            assert client.get(key) == "keep-me"
        finally:
            client.delete(key)

    def test_replay_rejects_key_outside_dls_namespace(self):
        """replay --delete must never delete non-DLS Redis keys."""
        client = get_redis_client()
        key = "osidb-dls-test:foreign-key"
        client.set(key, json.dumps({"task_name": "myapp.tasks.fake"}))
        try:
            with pytest.raises(SystemExit):
                call_command(
                    "dls",
                    "replay",
                    key,
                    "--delete",
                    stderr=StringIO(),
                )
            assert client.get(key) is not None
        finally:
            client.delete(key)

    def test_replay_command(self):
        """Test the replay subcommand."""
        self._create_test_entries(1)
        key = f"{DLS_KEY_PREFIX}:myapp.tasks.cmd_task_0:cmd-task-0"

        # Mock the Celery app's task registry
        mock_task = MagicMock()
        mock_result = MagicMock()
        mock_result.id = "replayed-task-id"
        mock_task.apply_async.return_value = mock_result

        with patch("osidb.management.commands.dls.app") as mock_app:
            mock_app.tasks.get.return_value = mock_task
            out = StringIO()
            call_command("dls", "replay", key, stdout=out)
            output = out.getvalue()
            assert "replayed successfully" in output
            assert "replayed-task-id" in output

    def test_replay_with_delete(self):
        """Test replay subcommand with --delete flag."""
        self._create_test_entries(1)
        key = f"{DLS_KEY_PREFIX}:myapp.tasks.cmd_task_0:cmd-task-0"

        mock_task = MagicMock()
        mock_result = MagicMock()
        mock_result.id = "replayed-task-id"
        mock_task.apply_async.return_value = mock_result

        with patch("osidb.management.commands.dls.app") as mock_app:
            mock_app.tasks.get.return_value = mock_task
            out = StringIO()
            call_command("dls", "replay", key, "--delete", stdout=out)
            output = out.getvalue()
            assert "replayed successfully" in output
            assert "Deleted from DLS" in output

        # Verify entry was deleted
        assert get_dls_entry(key) is None

    def test_replay_nonexistent(self):
        """Test replay of a nonexistent entry."""
        with pytest.raises(SystemExit):
            call_command("dls", "replay", "dls:nonexistent:key", stderr=StringIO())

    def test_replay_falls_back_to_send_task(self):
        """Test replay dispatches by name when the task is not imported locally."""
        self._create_test_entries(1)
        key = f"{DLS_KEY_PREFIX}:myapp.tasks.cmd_task_0:cmd-task-0"

        mock_result = MagicMock()
        mock_result.id = "replayed-task-id"

        with patch("osidb.management.commands.dls.app") as mock_app:
            mock_app.tasks.get.return_value = None
            mock_app.send_task.return_value = mock_result
            out = StringIO()
            call_command("dls", "replay", key, stdout=out)

            mock_app.send_task.assert_called_once_with(
                "myapp.tasks.cmd_task_0",
                args=["arg-0"],
                kwargs={"key": "value-0"},
                queue="default",
            )
            assert "replayed successfully" in out.getvalue()

    def test_replay_sync_manager_uses_manager_schedule(self):
        """SyncManager entries must replay through the manager lifecycle."""
        flaw = FlawFactory(embargoed=False)
        JiraTaskSyncManager.objects.create(
            name=JiraTaskSyncManager.__name__, sync_id=flaw.uuid
        )
        write_to_dls(
            task_id="sync-replay-1",
            task_name="sync_manager.jira_task_sync",
            args=[str(flaw.uuid)],
            kwargs={"object_id": str(flaw.uuid), "force": True},
            exception=RuntimeError("sync failed"),
            traceback_str="",
            original_queue="high",
            retries=6,
            sync_id=str(flaw.uuid),
            manager_name="JiraTaskSyncManager",
            consecutive_failures=6,
            replayable=True,
        )
        key = f"{DLS_KEY_PREFIX}:sync_manager.jira_task_sync:sync-replay-1"

        with (
            patch("osidb.sync_manager.JiraTaskSyncManager.schedule") as mock_schedule,
            patch("osidb.management.commands.dls.app") as mock_app,
        ):
            out = StringIO()
            call_command("dls", "replay", key, stdout=out)

        mock_schedule.assert_called_once_with(
            str(flaw.uuid), force=True, object_id=str(flaw.uuid)
        )
        mock_app.tasks.get.assert_not_called()
        mock_app.send_task.assert_not_called()
        assert "SyncManager replay scheduled" in out.getvalue()

    def test_replay_sync_manager_without_context_is_refused(self):
        """Entries without real invocation context must not be replayed."""
        flaw = FlawFactory(embargoed=False)
        JiraTaskSyncManager.objects.create(
            name=JiraTaskSyncManager.__name__, sync_id=flaw.uuid
        )
        write_to_dls(
            task_id="sync-replay-2",
            task_name="sync_manager.jira_task_sync",
            args=[],
            kwargs={},
            exception=RuntimeError("sync failed"),
            traceback_str="",
            original_queue="high",
            retries=6,
            sync_id=str(flaw.uuid),
            manager_name="JiraTaskSyncManager",
            consecutive_failures=6,
            replayable=False,
        )
        key = f"{DLS_KEY_PREFIX}:sync_manager.jira_task_sync:sync-replay-2"

        with patch("osidb.management.commands.dls.app") as mock_app:
            with pytest.raises(SystemExit):
                call_command("dls", "replay", key, stderr=StringIO())

        mock_app.tasks.get.assert_not_called()
        mock_app.send_task.assert_not_called()
        assert get_dls_entry(key) is not None

    def test_replay_sync_manager_task_without_manager_metadata_is_refused(self):
        """A sync_manager.* task must never be dispatched directly."""
        write_to_dls(
            task_id="sync-replay-no-manager",
            task_name="sync_manager.jira_task_sync",
            args=["flaw-uuid"],
            kwargs={"object_id": "flaw-uuid"},
            exception=RuntimeError("sync failed"),
            traceback_str="",
            original_queue="high",
            retries=6,
        )
        key = f"{DLS_KEY_PREFIX}:sync_manager.jira_task_sync:sync-replay-no-manager"

        with patch("osidb.management.commands.dls.app") as mock_app:
            with pytest.raises(SystemExit):
                call_command("dls", "replay", key, stderr=StringIO())

        mock_app.tasks.get.assert_not_called()
        mock_app.send_task.assert_not_called()
        assert get_dls_entry(key) is not None

    @freeze_time(datetime(2025, 7, 1))
    def test_replay_sync_manager_advances_scheduling_lifecycle(self):
        """Replay must advance last_scheduled_dt so started() does not revoke."""
        flaw = FlawFactory(embargoed=False)
        manager = JiraTaskSyncManager.objects.create(
            name=JiraTaskSyncManager.__name__,
            sync_id=flaw.uuid,
            last_scheduled_dt=datetime(2025, 6, 30, 22, 0, tzinfo=UTC),
            last_started_dt=datetime(2025, 6, 30, 22, 0, 1, tzinfo=UTC),
            last_failed_dt=datetime(2025, 6, 30, 22, 0, 2, tzinfo=UTC),
            last_consecutive_failures=6,
            permanently_failed=True,
        )
        write_to_dls(
            task_id="sync-replay-3",
            task_name="sync_manager.jira_task_sync",
            args=[str(flaw.uuid)],
            kwargs={"object_id": str(flaw.uuid)},
            exception=RuntimeError("sync failed"),
            traceback_str="",
            original_queue="high",
            retries=6,
            sync_id=str(flaw.uuid),
            manager_name="JiraTaskSyncManager",
            consecutive_failures=6,
            replayable=True,
        )
        key = f"{DLS_KEY_PREFIX}:sync_manager.jira_task_sync:sync-replay-3"

        with patch.object(
            JiraTaskSyncManager.sync_task, "apply_async"
        ) as mock_apply_async:
            with self.captureOnCommitCallbacks(execute=True):
                call_command("dls", "replay", key, stdout=StringIO())

        manager.refresh_from_db()
        assert manager.last_scheduled_dt > manager.last_started_dt
        mock_apply_async.assert_called_once_with(
            args=[str(flaw.uuid)], kwargs={"object_id": str(flaw.uuid)}
        )

        # started() must accept this as a fresh run, not revoke it as a
        # duplicate of the previous attempt.
        with patch.object(JiraTaskSyncManager, "revoke_sync_task") as mock_revoke:
            JiraTaskSyncManager.started(flaw.uuid, MagicMock())
        mock_revoke.assert_not_called()


class TestTaskFailureSignal(TestCase):
    """Test the Celery task_failure signal handler."""

    @staticmethod
    def _sender(
        max_retries=3, retries=3, queue="default", name="myapp.tasks.signal_task"
    ):
        return SimpleNamespace(
            name=name,
            max_retries=max_retries,
            request=SimpleNamespace(
                retries=retries,
                delivery_info={"routing_key": queue},
            ),
        )

    @patch("osidb.dls.write_to_dls")
    def test_permanent_failure_writes_to_dls(self, mock_write):
        """A task that exhausted its retries is captured with full context."""
        exception = RuntimeError("boom")
        on_task_failure(
            sender=self._sender(max_retries=3, retries=3),
            task_id="signal-task-id",
            exception=exception,
            args=("arg1",),
            kwargs={"key": "value"},
            traceback=None,
            einfo="Traceback ...\nRuntimeError: boom",
        )

        mock_write.assert_called_once()
        call = mock_write.call_args.kwargs
        assert call["task_id"] == "signal-task-id"
        assert call["task_name"] == "myapp.tasks.signal_task"
        assert call["args"] == ("arg1",)
        assert call["kwargs"] == {"key": "value"}
        assert call["exception"] is exception
        assert call["traceback_str"] == "Traceback ...\nRuntimeError: boom"
        assert call["original_queue"] == "default"
        assert call["retries"] == 3

    @patch("osidb.dls.write_to_dls")
    def test_failure_below_retry_limit_is_captured(self, mock_write):
        """A non-retryable exception is terminal even below max_retries.

        Celery reports retry attempts via task_retry, not task_failure, so a
        task_failure signal at retries=1/max_retries=3 must not be discarded.
        """
        on_task_failure(
            sender=self._sender(max_retries=3, retries=1),
            task_id="signal-task-id",
            exception=RuntimeError("boom"),
            args=(),
            kwargs={},
            traceback=None,
            einfo=None,
        )

        mock_write.assert_called_once()
        assert mock_write.call_args.kwargs["retries"] == 1

    @patch("osidb.dls.write_to_dls")
    def test_infinite_retry_task_terminal_failure_is_captured(self, mock_write):
        """A terminal failure is captured even with unlimited retries."""
        on_task_failure(
            sender=self._sender(max_retries=None, retries=10),
            task_id="signal-task-id",
            exception=RuntimeError("boom"),
            args=(),
            kwargs={},
            traceback=None,
            einfo=None,
        )

        mock_write.assert_called_once()
        assert mock_write.call_args.kwargs["retries"] == 10

    @patch("osidb.dls.write_to_dls")
    def test_sync_manager_task_failure_is_left_to_manager(self, mock_write):
        """SyncManager attempts are captured only by SyncManager.failed().

        The manager decides whether an attempt is permanent; capturing every
        terminal attempt here would also store transient failures it retries.
        """
        on_task_failure(
            sender=self._sender(
                max_retries=3, retries=0, name="sync_manager.jira_task_sync"
            ),
            task_id="signal-task-id",
            exception=RuntimeError("boom"),
            args=(),
            kwargs={},
            traceback=None,
            einfo=None,
        )

        mock_write.assert_not_called()

    @patch("osidb.dls.write_to_dls")
    def test_traceback_object_is_formatted(self, mock_write):
        """The traceback object is formatted when einfo is unavailable."""
        try:
            raise RuntimeError("boom")
        except RuntimeError as exc:
            exception = exc
            tb = exc.__traceback__

        on_task_failure(
            sender=self._sender(max_retries=0, retries=0),
            task_id="signal-task-id",
            exception=exception,
            args=(),
            kwargs={},
            traceback=tb,
            einfo=None,
        )

        mock_write.assert_called_once()
        assert "RuntimeError: boom" in mock_write.call_args.kwargs["traceback_str"]


class TestDLSMetrics(TestCase):
    """Test the celery.dls.size gauge registration."""

    def test_dls_size_gauge_reports_current_size(self):
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import InMemoryMetricReader

        reader = InMemoryMetricReader()
        provider = MeterProvider(metric_readers=[reader])
        meter = provider.get_meter("test")

        with (
            patch("osidb.dls.get_dls_size", return_value=7),
            patch("opentelemetry.metrics.get_meter", return_value=meter),
        ):
            register_dls_metrics()
            data = reader.get_metrics_data()

        gauges = [
            metric
            for resource_metric in data.resource_metrics
            for scope_metric in resource_metric.scope_metrics
            for metric in scope_metric.metrics
            if metric.name == "celery.dls.size"
        ]
        assert len(gauges) == 1
        assert gauges[0].data.data_points[0].value == 7
