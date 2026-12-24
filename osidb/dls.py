"""
Dead Letter Store (DLS) for capturing permanently failed Celery tasks.

This module provides Redis-backed storage for tasks that have permanently failed,
enabling operators to inspect and selectively retry them.
"""

import json
from datetime import UTC, datetime
from typing import Any

import redis  # type: ignore[import-untyped]
from celery.utils.log import get_task_logger
from django.conf import settings
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = get_task_logger(__name__)


class DLSSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OSIDB_DLS_")

    ttl_seconds: int = 604800


dls_settings = DLSSettings()

# DLS configuration
DLS_TTL_SECONDS = dls_settings.ttl_seconds  # 7 days by default
DLS_KEY_PREFIX = "dls"
DLS_KEY_NAMESPACE = f"{DLS_KEY_PREFIX}:"

# The DLS is best-effort: a stalled Redis must not block task failure handling
# indefinitely, so use finite connection and socket read timeouts.
DLS_REDIS_TIMEOUT_SECONDS = 5


def is_dls_key(key: Any) -> bool:
    """Return whether *key* belongs to the literal ``dls:`` namespace."""
    return isinstance(key, str) and key.startswith(DLS_KEY_NAMESPACE)


def validate_dls_key(key: str) -> str:
    """
    Validate that a key belongs to the DLS namespace.

    Raises:
        ValueError: If the key does not start with the literal ``dls:`` prefix.
    """
    if not is_dls_key(key):
        raise ValueError(
            f"Invalid DLS key {key!r}: must start with '{DLS_KEY_NAMESPACE}'"
        )
    return key


def validate_dls_pattern(pattern: str) -> str:
    """
    Validate that a Redis glob pattern is confined to the DLS namespace.

    A literal ``dls:`` prefix before any wildcard guarantees that the pattern
    cannot match keys outside the DLS namespace.

    Raises:
        ValueError: If the pattern does not start with the literal ``dls:`` prefix.
    """
    if not isinstance(pattern, str) or not pattern.startswith(DLS_KEY_NAMESPACE):
        raise ValueError(
            f"Invalid DLS pattern {pattern!r}: must start with '{DLS_KEY_NAMESPACE}'"
        )
    return pattern


def get_redis_client() -> redis.Redis:
    """
    Get Redis client from Celery broker URL.

    Finite connection/read timeouts are set explicitly because redis-py defaults
    to no timeout, which could otherwise stall failure handling indefinitely.

    Returns:
        Redis client instance
    """
    broker_url = settings.CELERY_BROKER_URL
    return redis.from_url(
        broker_url,
        decode_responses=True,
        socket_connect_timeout=DLS_REDIS_TIMEOUT_SECONDS,
        socket_timeout=DLS_REDIS_TIMEOUT_SECONDS,
    )


def write_to_dls(
    task_id: str,
    task_name: str,
    args: tuple,
    kwargs: dict,
    exception: Exception,
    traceback_str: str,
    original_queue: str,
    retries: int,
    **extra: Any,
) -> None:
    """
    Write a failed task to the Dead Letter Store.

    Args:
        task_id: Celery task ID
        task_name: Name of the task
        args: Task positional arguments
        kwargs: Task keyword arguments
        exception: Exception that caused the failure
        traceback_str: Full traceback as string
        original_queue: Queue the task was on
        retries: Number of retries attempted
        **extra: Additional metadata (e.g., sync_id, manager_name, consecutive_failures)
    """
    try:
        client = get_redis_client()
        key = f"{DLS_KEY_PREFIX}:{task_name}:{task_id}"

        payload = {
            "task_id": task_id,
            "task_name": task_name,
            "args": args,
            "kwargs": kwargs,
            "exception": {
                "type": exception.__class__.__name__,
                "message": str(exception),
            },
            "traceback": traceback_str,
            "failed_at": datetime.now(UTC).isoformat(),
            "original_queue": original_queue,
            "retries": retries,
            **extra,
        }

        # Store as JSON with TTL
        client.setex(key, DLS_TTL_SECONDS, json.dumps(payload, default=str))
        logger.info(
            f"DLS: Captured task {task_name}:{task_id} (TTL: {DLS_TTL_SECONDS}s)"
        )
    except Exception as e:
        # Don't let DLS failures break the task failure handling
        logger.error(f"DLS: Failed to write entry for {task_name}:{task_id}: {e}")


def list_dls_entries(pattern: str = f"{DLS_KEY_PREFIX}:*") -> list[str]:
    """
    List all DLS entry keys matching the pattern.

    Args:
        pattern: Redis key pattern confined to the ``dls:`` namespace
            (default: all DLS entries)

    Returns:
        List of DLS entry keys; empty if the pattern is invalid or Redis fails
    """
    try:
        validate_dls_pattern(pattern)
        client = get_redis_client()
        return sorted(client.scan_iter(match=pattern))
    except Exception as e:
        logger.error(f"DLS: Failed to list entries: {e}")
        return []


def get_dls_entry(key: str) -> dict | None:
    """
    Get a DLS entry by key.

    Args:
        key: DLS entry key in the ``dls:`` namespace

    Returns:
        DLS entry payload as dict, or None if not found or the key is invalid
    """
    try:
        validate_dls_key(key)
        client = get_redis_client()
        data = client.get(key)
        if data:
            payload = json.loads(data)
            if not isinstance(payload, dict):
                logger.error(f"DLS: Entry {key} is not a JSON object")
                return None
            return payload
        return None
    except Exception as e:
        logger.error(f"DLS: Failed to get entry {key}: {e}")
        return None


def delete_dls_entry(key: str) -> bool:
    """
    Delete a DLS entry.

    The literal ``dls:`` prefix is enforced here as well as at the command
    boundary so direct callers cannot delete arbitrary Redis keys.

    Args:
        key: DLS entry key in the ``dls:`` namespace

    Returns:
        True if deleted, False otherwise (including for non-DLS keys)
    """
    try:
        validate_dls_key(key)
        client = get_redis_client()
        result = client.delete(key)
        return bool(result)
    except Exception as e:
        logger.error(f"DLS: Failed to delete entry {key}: {e}")
        return False


def get_dls_size(pattern: str = f"{DLS_KEY_PREFIX}:*") -> int:
    """
    Get the number of DLS entries matching the pattern.

    This is used for the celery.dls.size gauge metric. It counts with a
    cursor-based scan rather than the blocking Redis ``KEYS`` command.

    Args:
        pattern: Redis key pattern confined to the ``dls:`` namespace
            (default: all DLS entries)

    Returns:
        Number of DLS entries; 0 if the pattern is invalid or Redis fails
    """
    try:
        validate_dls_pattern(pattern)
        client = get_redis_client()
        return sum(1 for _ in client.scan_iter(match=pattern))
    except Exception as e:
        logger.error(f"DLS: Failed to get size: {e}")
        return 0


def _observe_dls_size(options: Any = None):
    """
    OpenTelemetry observable-gauge callback reporting the DLS entry count.

    Args:
        options: Callback options provided by the OTel SDK (unused)

    Yields:
        Observation with the current number of DLS entries
    """
    from opentelemetry.metrics import Observation

    try:
        yield Observation(get_dls_size(), {})
    except Exception:
        logger.exception("DLS: Failed to observe size")


def register_dls_metrics() -> None:
    """
    Register DLS gauges with the global OpenTelemetry meter.

    Safe to call when OpenTelemetry is not configured: the API returns a
    no-op proxy meter in that case.
    """
    try:
        from opentelemetry import metrics

        meter = metrics.get_meter(__name__)
        meter.create_observable_gauge(
            name="celery.dls.size",
            description="Number of entries in the dead-letter store",
            callbacks=[_observe_dls_size],
        )
    except Exception:
        logger.exception("DLS: Failed to register metrics")


def get_dls_entry_summary(key: str) -> dict | None:
    """
    Get a summary of a DLS entry for list display.

    Args:
        key: DLS entry key

    Returns:
        Summary dict with key fields, or None if not found
    """
    entry = get_dls_entry(key)
    if not entry:
        return None

    return {
        "key": key,
        "task_name": entry.get("task_name"),
        "task_id": entry.get("task_id"),
        "failed_at": entry.get("failed_at"),
        "exception_type": entry.get("exception", {}).get("type"),
        "exception_message": entry.get("exception", {}).get("message", "")[:100],
        "retries": entry.get("retries"),
        "sync_id": entry.get("sync_id"),
        "manager_name": entry.get("manager_name"),
    }
