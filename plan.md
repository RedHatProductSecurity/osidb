# Dead Letter Store Implementation Plan (OSIDB-5518)

## Overview
Implement a Redis-backed Dead Letter Store (DLS) to capture permanently failed Celery tasks, enabling operators to inspect and selectively retry them.

## Requirements Analysis

### Current State
- SyncManager tracks task lifecycle (scheduled, started, finished, failed)
- `SyncManager.failed()` method marks tasks as permanently failed when:
  - `last_consecutive_failures >= MAX_CONSECUTIVE_FAILURES` (5)
  - Or `permanent=True` is explicitly passed
- No automatic quarantine mechanism for permanently failed tasks
- No way to replay failed tasks without manual intervention

### Target State
- Failed tasks captured in Redis with full context
- Configurable TTL (default 7 days)
- Management command to list/inspect/replay quarantined tasks
- Metrics for monitoring DLS size

## Implementation Plan

### 1. Redis Connection Module (`osidb/dls.py`)
Create a dedicated module for Dead Letter Store operations:
- Get Redis client from Celery broker URL
- Constants for DLS key format (`dls:<task_name>:<task_id>`)
- TTL configuration from env var `OSIDB_DLS_TTL_SECONDS` (default: 604800 = 7 days)
- Helper functions:
  - `write_to_dls(task_id, task_name, args, kwargs, exception, traceback, original_queue, retries, **extra)`
  - `list_dls_entries(pattern='dls:*')`
  - `get_dls_entry(key)`
  - `delete_dls_entry(key)`
  - `get_dls_size()`

### 2. Celery Signal Handler (`config/celery.py`)
Add `task_failure` signal handler:
- Check if `retries >= max_retries` (permanent failure)
- Extract task metadata (id, name, args, kwargs, exception, traceback, queue)
- Call `write_to_dls()` with full context
- Include timestamp (`failed_at`)

### 3. SyncManager Integration (`osidb/sync_manager.py`)
Update `SyncManager.failed()` method:
- When `permanently_failed=True`, write to DLS
- Include sync manager metadata:
  - `sync_id`
  - `manager_name` (class name)
  - `consecutive_failures`
  - Any other relevant sync manager state

### 4. Management Command (`osidb/management/commands/dls.py`)
Create Django management command with subcommands:
- `list` - List all DLS entries with summary info
  - Options: `--pattern` for filtering, `--json` for JSON output
- `inspect <key>` - Show full details of a DLS entry
  - Display: task_id, task_name, args, kwargs, exception, traceback, failed_at, etc.
- `replay <key>` - Requeue a task from DLS
  - Extract args/kwargs and resubmit to Celery
  - Option: `--delete` to remove from DLS after replay
- `clear` - Remove all or filtered DLS entries
  - Options: `--pattern`, `--confirm`

### 5. Metrics (`osidb/dls.py`)
Add gauge metric:
- `celery.dls.size` - Total number of entries in DLS
- Can be consumed by existing monitoring/alerting tasks

## File Changes

### New Files
1. `/home/atorresj/Projects/osidb-worktrees/dead-letter-store/osidb/dls.py`
   - Redis connection and DLS operations
   
2. `/home/atorresj/Projects/osidb-worktrees/dead-letter-store/osidb/management/commands/dls.py`
   - Management command for DLS operations

### Modified Files
1. `/home/atorresj/Projects/osidb-worktrees/dead-letter-store/config/celery.py`
   - Add `task_failure` signal handler
   
2. `/home/atorresj/Projects/osidb-worktrees/dead-letter-store/osidb/sync_manager.py`
   - Update `SyncManager.failed()` to write to DLS

## Testing Strategy

### Unit Tests
- Test DLS write/read/delete operations
- Test signal handler logic
- Test management command subcommands

### Integration Tests
- Test end-to-end flow: task failure → DLS entry → replay
- Test SyncManager permanent failure → DLS capture
- Test TTL expiration

## Implementation Order
1. Create `osidb/dls.py` with Redis connection and core operations
2. Add Celery signal handler in `config/celery.py`
3. Update `SyncManager.failed()` in `osidb/sync_manager.py`
4. Implement management command `osidb/management/commands/dls.py`
5. Add tests
6. Validate with manual testing

## Design Decisions Recap
- **Individual Redis keys with native EXPIRE**: Automatic TTL enforcement without cleanup task
- **Redis rather than database**: Independent of PostgreSQL, simpler failure path
- **Best-effort**: No persistence until Redis persistence is enabled separately (current: emptyDir volume)
