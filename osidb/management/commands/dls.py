"""
Django management command for Dead Letter Store operations.

Provides subcommands to list, inspect, replay, and clear failed tasks.
"""

import json
import sys

from django.core.management.base import BaseCommand

from config.celery import app
from osidb.dls import (
    delete_dls_entry,
    get_dls_entry,
    get_dls_entry_summary,
    get_dls_size,
    list_dls_entries,
    validate_dls_key,
    validate_dls_pattern,
)


class Command(BaseCommand):
    help = "Manage the Dead Letter Store for permanently failed tasks"

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(dest="subcommand", help="DLS subcommands")

        # List subcommand
        list_parser = subparsers.add_parser("list", help="List all DLS entries")
        list_parser.add_argument(
            "--pattern",
            default="dls:*",
            help="Redis key pattern to filter entries (default: dls:*)",
        )
        list_parser.add_argument(
            "--json",
            action="store_true",
            help="Output in JSON format",
        )

        # Inspect subcommand
        inspect_parser = subparsers.add_parser(
            "inspect", help="Show full details of a DLS entry"
        )
        inspect_parser.add_argument("key", help="DLS entry key")
        inspect_parser.add_argument(
            "--json",
            action="store_true",
            help="Output in JSON format",
        )

        # Replay subcommand
        replay_parser = subparsers.add_parser("replay", help="Requeue a task from DLS")
        replay_parser.add_argument("key", help="DLS entry key")
        replay_parser.add_argument(
            "--delete",
            action="store_true",
            help="Delete entry from DLS after replay",
        )

        # Clear subcommand
        clear_parser = subparsers.add_parser("clear", help="Remove DLS entries")
        clear_parser.add_argument(
            "--pattern",
            default="dls:*",
            help="Redis key pattern to filter entries (default: dls:*)",
        )
        clear_parser.add_argument(
            "--confirm",
            action="store_true",
            help="Skip confirmation prompt",
        )

        # Size subcommand
        size_parser = subparsers.add_parser("size", help="Show number of DLS entries")
        size_parser.add_argument(
            "--pattern",
            default="dls:*",
            help="Redis key pattern to filter entries (default: dls:*)",
        )

    def _validated_key(self, key: str) -> str:
        """Validate a DLS key at the command boundary."""
        try:
            return validate_dls_key(key)
        except ValueError as e:
            self.stderr.write(f"Error: {e}")
            sys.exit(1)

    def _validated_pattern(self, pattern: str) -> str:
        """Validate a DLS pattern at the command boundary."""
        try:
            return validate_dls_pattern(pattern)
        except ValueError as e:
            self.stderr.write(f"Error: {e}")
            sys.exit(1)

    def handle(self, *args, **options):
        subcommand = options.get("subcommand")

        if not subcommand:
            self.stderr.write("Error: No subcommand specified")
            self.stderr.write("Use --help to see available subcommands")
            sys.exit(1)

        if subcommand == "list":
            self.handle_list(options)
        elif subcommand == "inspect":
            self.handle_inspect(options)
        elif subcommand == "replay":
            self.handle_replay(options)
        elif subcommand == "clear":
            self.handle_clear(options)
        elif subcommand == "size":
            self.handle_size(options)
        else:
            self.stderr.write(f"Error: Unknown subcommand '{subcommand}'")
            sys.exit(1)

    def handle_list(self, options):
        """List all DLS entries."""
        pattern = self._validated_pattern(options["pattern"])
        as_json = options["json"]

        keys = list_dls_entries(pattern)

        if not keys:
            self.stdout.write("[]" if as_json else "No DLS entries found")
            return

        if as_json:
            summaries = []
            for key in keys:
                summary = get_dls_entry_summary(key)
                if summary:
                    summaries.append(summary)
            self.stdout.write(json.dumps(summaries, indent=2))
        else:
            self.stdout.write(f"Found {len(keys)} DLS entries:\n")
            self.stdout.write(
                f"{'Key':<60} {'Task':<40} {'Failed At':<20} {'Exception':<30}"
            )
            self.stdout.write("-" * 150)

            for key in keys:
                summary = get_dls_entry_summary(key)
                if summary:
                    self.stdout.write(
                        f"{summary['key']:<60} "
                        f"{summary['task_name']:<40} "
                        f"{summary['failed_at']:<20} "
                        f"{summary['exception_type']:<30}"
                    )

    def handle_inspect(self, options):
        """Show full details of a DLS entry."""
        key = self._validated_key(options["key"])
        as_json = options["json"]

        entry = get_dls_entry(key)

        if not entry:
            self.stderr.write(f"Error: DLS entry '{key}' not found")
            sys.exit(1)

        if as_json:
            self.stdout.write(json.dumps(entry, indent=2))
        else:
            self.stdout.write(f"DLS Entry: {key}\n")
            self.stdout.write("=" * 80)
            self.stdout.write(f"Task ID:       {entry.get('task_id')}")
            self.stdout.write(f"Task Name:     {entry.get('task_name')}")
            self.stdout.write(f"Failed At:     {entry.get('failed_at')}")
            self.stdout.write(f"Queue:         {entry.get('original_queue')}")
            self.stdout.write(f"Retries:       {entry.get('retries')}")

            if "sync_id" in entry:
                self.stdout.write(f"Sync ID:       {entry.get('sync_id')}")
            if "manager_name" in entry:
                self.stdout.write(f"Manager:       {entry.get('manager_name')}")
            if "consecutive_failures" in entry:
                self.stdout.write(f"Consecutive:   {entry.get('consecutive_failures')}")

            self.stdout.write(
                f"\nArgs:          {json.dumps(entry.get('args', []), indent=2)}"
            )
            self.stdout.write(
                f"\nKwargs:        {json.dumps(entry.get('kwargs', {}), indent=2)}"
            )

            exc = entry.get("exception", {})
            self.stdout.write(f"\nException:     {exc.get('type')}")
            self.stdout.write(f"Message:       {exc.get('message')}")

            self.stdout.write(f"\nTraceback:\n{entry.get('traceback', 'N/A')}")

    @staticmethod
    def _sync_replay_context(entry: dict) -> tuple:
        """
        Resolve a SyncManager DLS entry into a manager-aware schedule call.

        Returns:
            Tuple of (manager_class, sync_id, schedule_args, schedule_kwargs).

        Raises:
            ValueError: If the entry lacks the original invocation context.
        """
        from osidb.sync_manager import SyncManager

        manager_name = entry.get("manager_name")
        sync_id = entry.get("sync_id")
        if not manager_name or not sync_id:
            raise ValueError("SyncManager entry is missing manager_name or sync_id")

        manager_cls = next(
            (
                cls
                for cls in SyncManager.__subclasses__()
                if cls.__name__ == manager_name
            ),
            None,
        )
        if manager_cls is None:
            raise ValueError(f"SyncManager '{manager_name}' is not registered")

        task_args = entry.get("args") or []
        task_kwargs = entry.get("kwargs") or {}
        if (
            not isinstance(task_args, list)
            or not isinstance(task_kwargs, dict)
            or not task_args
            or str(task_args[0]) != str(sync_id)
        ):
            raise ValueError(
                "SyncManager entry does not contain the original task "
                "invocation context"
            )

        # Keep the original kwargs intact. The standard scheduling path re-injects
        # object_id (overwriting the same value), while BZSyncManager's custom
        # schedule() forwards kwargs as-is, so stripping it would lose context.
        schedule_kwargs = dict(task_kwargs)
        return manager_cls, sync_id, task_args[1:], schedule_kwargs

    def handle_replay(self, options):
        """Requeue a task from DLS."""
        key = self._validated_key(options["key"])
        delete_after = options["delete"]

        entry = get_dls_entry(key)

        if not entry:
            self.stderr.write(f"Error: DLS entry '{key}' not found")
            sys.exit(1)

        manager_name = entry.get("manager_name")
        if manager_name and entry.get("replayable") is not True:
            self.stderr.write("Error: SyncManager entry has no replayable task context")
            sys.exit(1)

        task_name = entry.get("task_name")
        if (
            not manager_name
            and isinstance(task_name, str)
            and task_name.startswith("sync_manager.")
        ):
            # Direct dispatch would bypass SyncManager.started() scheduling
            # state and be revoked as a duplicate.
            self.stderr.write(
                "Error: SyncManager task entry is missing manager metadata"
            )
            sys.exit(1)

        try:
            if manager_name:
                # SyncManager tasks must go through their scheduling lifecycle
                # so last_scheduled_dt advances and started() does not revoke
                # the replayed run as a duplicate.
                manager_cls, sync_id, args, kwargs = self._sync_replay_context(entry)
                manager_cls.schedule(sync_id, *args, **kwargs)
                self.stdout.write(
                    self.style.SUCCESS(
                        f"SyncManager replay scheduled: {manager_name} "
                        f"(sync_id: {sync_id})"
                    )
                )
            else:
                if entry.get("replayable") is False:
                    raise ValueError("DLS entry is marked non-replayable")

                if not task_name:
                    raise ValueError("DLS entry is missing task_name")
                args = entry.get("args", [])
                kwargs = entry.get("kwargs", {})
                original_queue = entry.get("original_queue", "default")

                # Prefer the locally registered task when available. Management
                # commands do not run Celery's worker autodiscovery, so most task
                # modules are not imported here; fall back to send_task(), which
                # dispatches by name without requiring a local task instance.
                task = app.tasks.get(task_name)
                if task is not None:
                    result = task.apply_async(
                        args=args,
                        kwargs=kwargs,
                        queue=original_queue,
                    )
                else:
                    result = app.send_task(
                        task_name,
                        args=args,
                        kwargs=kwargs,
                        queue=original_queue,
                    )

                self.stdout.write(
                    self.style.SUCCESS(
                        f"Task replayed successfully: {task_name} (ID: {result.id})"
                    )
                )

            # Delete from DLS if requested
            if delete_after:
                if delete_dls_entry(key):
                    self.stdout.write(f"Deleted from DLS: {key}")
                else:
                    self.stderr.write("Warning: Failed to delete entry from DLS")

        except Exception as e:
            self.stderr.write(f"Error replaying task: {e}")
            sys.exit(1)

    def handle_clear(self, options):
        """Remove DLS entries."""
        pattern = self._validated_pattern(options["pattern"])
        confirm = options["confirm"]

        keys = list_dls_entries(pattern)

        if not keys:
            self.stdout.write("No DLS entries found")
            return

        self.stdout.write(f"Found {len(keys)} DLS entries matching pattern '{pattern}'")

        if not confirm:
            response = input("Are you sure you want to delete these entries? [y/N]: ")
            if response.lower() not in ("y", "yes"):
                self.stdout.write("Cancelled")
                return

        deleted = 0
        for key in keys:
            if delete_dls_entry(key):
                deleted += 1

        self.stdout.write(
            self.style.SUCCESS(f"Deleted {deleted}/{len(keys)} DLS entries")
        )

    def handle_size(self, options):
        """Show number of DLS entries."""
        pattern = self._validated_pattern(options["pattern"])
        size = get_dls_size(pattern)
        self.stdout.write(f"DLS size (pattern '{pattern}'): {size}")
