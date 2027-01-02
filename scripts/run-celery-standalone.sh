#!/usr/bin/env bash

rm -f /tmp/celery_worker.pid
exec celery -A config worker --pool=gevent --pidfile /tmp/celery_worker.pid -f celery.log --loglevel DEBUG --concurrency=100 -E -Q high
