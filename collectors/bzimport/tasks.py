"""
Bugzilla collector celery tasks
"""

from celery.schedules import crontab
from celery.utils.log import get_task_logger

from collectors.framework.models import collector

from .collectors import BugzillaTrackerCollector
from .constants import (
    BZ_TRACKER_COLLECTOR_ENABLED,
)

logger = get_task_logger(__name__)


@collector(
    base=BugzillaTrackerCollector,
    crontab=crontab(),
    depends_on=["collectors.product_definitions.tasks.product_definitions_collector"],
    enabled=BZ_TRACKER_COLLECTOR_ENABLED,
)
def bztracker_collector(collector_obj):
    logger.info(f"Collector {collector_obj.name} is running")
    return collector_obj.collect()
