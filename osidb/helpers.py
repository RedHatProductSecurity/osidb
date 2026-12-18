"""
Helpers for direct or development shell usage
"""

import functools
import json
import logging
import logging.handlers
import re
import ssl
import sys
import time
import warnings
from datetime import timedelta
from os import getenv
from typing import Any, Callable, List, Type, Union, cast

from celery._state import get_current_task
from django.conf import settings
from django.db import connection, models, transaction
from django.db.models import Exists, OuterRef, Q
from django.db.models.functions import Now
from django.utils.timezone import datetime, make_aware
from django_deprecate_fields import DeprecatedField, logger
from requests.exceptions import JSONDecodeError
from requests.models import Response
from rest_framework.exceptions import ValidationError
from rest_framework.request import Request

from osidb.core import (
    restore_user_acl_session,
    set_user_acls,
    snapshot_user_acl_session,
)
from osidb.validators import CVE_RE_STR, restrict_regex

from .exceptions import OSIDBException


def compact_change_events(
    *, batch_size=1000, history_days=0, max_batches=1000, seconds=60
):
    """Bounded head-preserving compaction on the application connection.

    Call through the scheduled task or CLI, whose bypass_rls decorator supplies
    ALL_GROUPS so hidden parents cannot look like orphans. Each batch commits
    independently; no SQL role elevation or stored pruning function is used.
    """
    # Models import helpers during startup; keep this dependency lazy.
    from osidb.models import Flaw, FlawChangeEvent

    if connection.in_atomic_block:
        raise ValueError("Compaction requires top-level, short batch transactions")
    if not 1 <= batch_size <= 5000 or not 0 <= history_days <= 36500:
        raise ValueError("Invalid batch size/history retention")
    if not 1 <= max_batches <= 10000 or not 0 < seconds <= 3600:
        raise ValueError("Invalid compaction run budget")
    started = time.monotonic()
    after_id = deleted = batches = 0
    exhausted = False
    newer = FlawChangeEvent.objects.filter(flaw_id=OuterRef("flaw_id")).filter(
        Q(updated_dt__gt=OuterRef("updated_dt"))
        | Q(updated_dt=OuterRef("updated_dt"), id__gt=OuterRef("id"))
    )
    eligible = Q(Exists(newer))
    if history_days:
        eligible &= Q(updated_dt__lt=Now() - timedelta(days=history_days))
    eligible |= Q(~Exists(Flaw.objects.filter(uuid=OuterRef("flaw_id"))))
    while batches < max_batches and time.monotonic() - started < seconds:
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='1s'")
            cursor.execute("SET LOCAL statement_timeout='10s'")
            ids = list(
                FlawChangeEvent.objects.filter(eligible, id__gt=after_id)
                .order_by("id")
                .select_for_update(skip_locked=True)
                .values_list("id", flat=True)[:batch_size]
            )
            count, _ = FlawChangeEvent.objects.filter(pk__in=ids).delete()
            if ids:
                after_id = ids[-1]
        batches += 1
        deleted += count
        if not count:
            exhausted = True
            break
    return {
        "deleted": deleted,
        "batches": batches,
        "seconds": time.monotonic() - started,
        "exhausted_snapshot": exhausted,
        "history_days": history_days,
    }


def cve_id_comparator(cve_id: str) -> tuple[int, int]:
    """
    comparator to sort CVE IDs by

        1) the year
        2) the sequence
    """
    _, year, seq = cve_id.split("-", maxsplit=2)
    return int(year), int(seq)


def differ(instance1, instance2, attributes):
    """
    boolean check whether the given instances
    have any differences in the given attributes

    the caller is responsible for making sure that
    the given instances really have the attributes
    """
    for attribute in attributes:
        if getattr(instance1, attribute) != getattr(instance2, attribute):
            return True
    return False


def ensure_list(item):
    """
    helper to ensure that the item is list
    """
    return item if isinstance(item, list) else [item]


def filter_cves(strings, inverse=False):
    """
    CVE strings filter helper
    """
    return (
        [s for s in strings if not re.match(restrict_regex(CVE_RE_STR), s)]
        if inverse
        else [s for s in strings if re.match(restrict_regex(CVE_RE_STR), s)]
    )


def get_flaw_or_404(pk, queryset=None):
    """
    get flaw instance or raise HTTP 404 error
    """
    from django.http import Http404

    from osidb.models import Flaw

    try:
        return Flaw.objects.get_by_identifier(pk, queryset=queryset)
    except Flaw.DoesNotExist as e:
        raise Http404 from e


def require_flaw_write_or_404(flaw):
    """
    Raise Http404 unless the current session ``osidb.acl`` intersects the
    flaw's write ACLs. Used to conceal write-denied mutations as 404s
    (same style as get_flaw_or_404) instead of surfacing RLS errors.
    """
    import uuid

    from django.db import connection
    from django.http import Http404

    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('osidb.acl', true)")
        raw = cursor.fetchone()[0]

    if not raw:
        raise Http404

    session_acls = {uuid.UUID(part) for part in raw.split(",") if part}
    if not session_acls.intersection(flaw.acl_write):
        raise Http404


def get_flaw_with_related_objects():
    """
    Returns a Flaw queryset with prefetch_related and select_related
    to minimize database queries during workflow promotion operations.
    """
    from osidb.models import Flaw

    return Flaw.objects.prefetch_related(
        # Flaw's direct reverse relationships
        "acknowledgments",
        "affects",
        "comments",
        "cvss_scores",
        "package_versions",
        "references",
        "labels",
        "alerts",
        "upstream_data",
        # Affects and their related objects
        "affects__cvss_scores",
        "affects__tracker",
        "affects__tracker__affects",
        "affects__alerts",
        "affects__tracker__alerts",
    )


# Replaces strtobool from the deprecated distutils library
def strtobool(val: str):
    val = val.lower()
    if val in {"y", "yes", "t", "true", "on", "1"}:
        return True
    elif val in {"n", "no", "f", "false", "off", "0"}:
        return False

    raise ValueError(f"invalid truth value {val}")


def get_env(
    key: str,
    default: Union[None, str] = None,
    is_bool: bool = False,
    is_int: bool = False,
    is_json: bool = False,
) -> Any:
    """get environment variable"""
    if (is_bool and is_int) or (is_bool and is_json) or (is_int and is_json):
        raise OSIDBException(
            "Expected environment variable cannot be of multiple types at the same time"
        )

    value = getenv(key, default)
    # consider empty string as empty value
    # as setting the value to non-existing env variable
    # in compose.yml results in an empty string
    if value == "":
        value = default

    if is_bool:
        value = strtobool(value)
    if is_int:
        value = int(value)
    if is_json:
        value = json.loads(value)

    return value


def get_env_groups(key: str) -> list:
    """
    Read an environment variable and normalize it to a list of group names.

    Accepts either a JSON array or a plain string and always returns a list.
    """
    value = get_env(key)
    if value is None:
        raise OSIDBException(f"Required environment variable {key} is not set")
    try:
        parsed = json.loads(value)
        if isinstance(parsed, list):
            return parsed
        return [str(parsed)]
    except (json.JSONDecodeError, TypeError):
        return [value]


def get_env_date(key: str, default: str = "") -> Union[datetime, None]:
    """
    get a date environment variable of the ISO format (YYYY-MM-DD)

    returns None if neither the variable nor the default is set
    """
    value = getenv(key, default)
    # consider empty string as empty value
    # as setting the value to non-existing env variable
    # in compose.yml results in an empty string
    if value == "":
        value = default
    if not value:
        return None
    return make_aware(datetime.fromisoformat(value))


def get_unique_meta_attr_keys(model: Type[models.Model]) -> List[str]:
    """Get all unique meta_attr keys which currently exist in database"""

    try:
        model._meta.get_field("meta_attr")
    except models.FieldDoesNotExist:
        return []

    keys_tuples = model.objects.values_list("meta_attr__keys")
    keys_sets = map(lambda x: set(x[0]), keys_tuples)
    unique_meta_attr_keys = list(set().union(*keys_sets))
    return sorted(unique_meta_attr_keys)


def get_model_fields(model: Type[models.Model]) -> List[str]:
    """Get all field names of the model"""
    return [field.name for field in model._meta.get_fields()]


def get_mixin_subclases(mixin):
    """Gets all non-abstract models that inherit from a mixin."""
    result = []
    for subclass in mixin.__subclasses__():
        if subclass._meta.abstract:
            result.extend(get_mixin_subclases(subclass))
        else:
            result.append(subclass.__name__)
    return result


class TaskFormatter(logging.Formatter):
    """
    Custom formatter based on celery 'celery.utils.log.TaskFormatter'
    which injects the 'task_name' and 'task_id' into the logs whenever
    the logs are emitted during the Celery task execution
    """

    def format(self, record):
        task = get_current_task()
        if task and task.request:
            # Executed inside Celery task - inject task_name and task_id
            record.__dict__.update(task_id=f"[{task.request.id}]", task_name=task.name)
        else:
            # Executed outside Celery task - use name isntead of the task_name
            # and omit the task_id
            record.__dict__.setdefault("task_name", record.__dict__.get("name"))
            record.__dict__.setdefault("task_id", "")
        return super().format(record)


# Part of the following code is subject to a different license and copyright
# holder:

# Copyright 2018 3YOURMIND GmbH

# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at

# http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


class DynamicDeprecatedField(DeprecatedField):
    """
    This override allows a return_instead callable with argument.
    """

    def __get__(self, obj, type=None):
        msg = "accessing deprecated field %s.%s" % (
            obj.__class__.__name__,
            self._get_name(obj),
        )
        warnings.warn(msg, DeprecationWarning, stacklevel=2)
        logger.warning(msg)
        if not callable(self.val):
            return self.val
        # this version of the code, when compared to the original, makes it
        # so that if val is callable, its output can depend on the Model object
        # instance
        try:
            return self.val(obj)
        except TypeError:
            # the callable that was passed does not support any arguments
            return self.val()


def deprecate_field(field_instance, return_instead=None):
    """
    Can be used in models to delete a Field in a Backwards compatible manner.
    The process for deleting old model Fields is:
    1. Mark a field as deprecated by wrapping the field with this function
    2. Wait until (1) is deployed to every relevant server/branch
    3. Delete the field from the model.

    For (1) and (3) you need to run ./manage.py makemigrations:
    :param field_instance: The field to deprecate
    :param return_instead: A value or function that
    the field will pretend to have
    """
    # this version of the code, when compared to the original, makes use
    # of DynamicDeprecatedField instead of DeprecatedField.
    if not set(sys.argv) & {"makemigrations", "migrate", "showmigrations"}:
        return DynamicDeprecatedField(return_instead)

    field_instance.null = True
    return field_instance


def safe_get_response_content(response: Response):
    """
    Returns either JSON or plaintext response content based
    on the response content type
    """
    try:
        return response.json()
    except JSONDecodeError:
        return response.text


class JSONSocketHandler(logging.handlers.SocketHandler):
    """
    Custom Socket handler class for JSON formatting and TLS/SSL support
    """

    def __init__(self, *args, logfile: str, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.logfile = logfile

    def makePickle(self, record: logging.LogRecord) -> bytes:
        """
        Pickles the formatted record in binary format and makes it ready for
        transimission. Adds information about destination logfile.
        """
        formatted_record = self.formatter.format(record)
        record_json = {"formatted_record": formatted_record, "logfile": self.logfile}
        encoded_json = f"{json.dumps(record_json)}\n".encode(encoding="utf-8")
        return encoded_json

    def makeSocket(self, *args, **kwargs):
        """
        A factory method which allows subclasses to define the precise
        type of socket they want with TLS/SSL support.
        """

        result = super().makeSocket(*args, *kwargs)

        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        context.load_verify_locations(
            cafile="/opt/app-root/etc/logstash/certs/osidb-logstash-ca.crt"
        )
        context.load_cert_chain(
            certfile="/opt/app-root/etc/logstash/certs/osidb-logstash.crt",
            keyfile="/opt/app-root/etc/logstash/certs/osidb-logstash.key",
        )

        result = context.wrap_socket(result, server_hostname=self.address[0])
        return result


def bypass_rls(f: Callable) -> Callable:
    """
    Bypass Row-Level Security checks in the database.

    When a callable is decorated with this helper, the ACLs will be set to
    ALL_GROUPS, effectively bypassing Row-Level Security / Authorization.
    After the callable returns, the previous ``osidb.acl`` session values per
    connection are restored (same as before the decorator ran), not cleared.

    Be aware of the implications of bypassing RLS, namely that any actions
    that depend on a user's permissions will not work correctly if executed
    within the lifetime of the callable that this decorator wraps.

    Should be used with system-driven processes mostly:
        * Migrations
        * Collectors & Scheduled tasks
        * Non user-driven processes
    """

    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        previous_acl = snapshot_user_acl_session()
        set_user_acls(settings.ALL_GROUPS)
        try:
            return f(*args, **kwargs)
        finally:
            restore_user_acl_session(previous_acl)

    return wrapped


def get_execution_env() -> str:
    """
    Returns the current execution environment for the running Django app.

    e.g. local, stage, prod, ci
    """
    env = getenv("OSIDB_ENV", "")
    if env:
        return env
    module = getenv("DJANGO_SETTINGS_MODULE", "")
    if "deployed" in module:
        return "prod"
    return module.split("_")[-1]


def get_bugzilla_api_key(request: Request) -> str:
    """
    Checks that a user-provided Bugzilla API token exists and returns it.

    The token can either be provided through the Bugzilla-Api-Key HTTP header
    on each request or it can be retrieved from the integrations store if the
    user has previously stored it using PATCH /osidb/integrations.
    """
    from django.contrib.auth.models import User

    from osidb.integrations import IntegrationRepository, IntegrationSettings

    # explicitly passed-through token takes precedence
    if not (bz_api_key := request.META.get("HTTP_BUGZILLA_API_KEY")):
        integration_settings = IntegrationSettings()
        integration_repo = IntegrationRepository(integration_settings)
        user = cast(User, request.user)
        bz_api_key = integration_repo.read_bz_token(user.username)

    if not bz_api_key:
        raise ValidationError(
            {
                "Bugzilla-Api-Key": "This HTTP header is required or token must be stored via /osidb/integrations"
            }
        )

    return bz_api_key


def get_jira_api_key(request: Request) -> str:
    """
    Checks that a user-provided JIRA API token exists and returns it.

    The token can either be provided through the Jira-Api-Key HTTP header
    on each request or it can be retrieved from the integrations store if the
    user has previously stored it using PATCH /osidb/integrations.
    """
    from django.contrib.auth.models import User

    from osidb.integrations import IntegrationRepository, IntegrationSettings

    # explicitly passed-through token takes precedence
    if not (jira_api_key := request.META.get("HTTP_JIRA_API_KEY")):
        integration_settings = IntegrationSettings()
        integration_repo = IntegrationRepository(integration_settings)
        user = cast(User, request.user)
        jira_api_key = integration_repo.read_jira_token(user.username)

    if not jira_api_key:
        raise ValidationError(
            {
                "Jira-Api-Key": "This HTTP header is required or token must be stored via /osidb/integrations"
            }
        )

    return jira_api_key


def get_jira_api_email(request: Request) -> str:
    """
    Checks that a user-provided JIRA API email exists and returns it.

    The email can either be provided through the Jira-Api-Email HTTP header
    on each request or it can be retrieved from the integrations store if the
    user has previously stored it using PATCH /osidb/integrations.
    """
    from django.contrib.auth.models import User

    from osidb.integrations import IntegrationRepository, IntegrationSettings

    user = cast(User, request.user)

    # explicitly passed-through header takes precedence
    if not (jira_api_email := request.META.get("HTTP_JIRA_API_EMAIL")):
        integration_settings = IntegrationSettings()
        integration_repo = IntegrationRepository(integration_settings)
        jira_api_email = integration_repo.read_jira_email(user.username)

    # fall back to deriving email from username
    if not jira_api_email:
        jira_api_email = f"{user.username}@redhat.com"

    return jira_api_email


def get_jira_cloud_id(kerberos_id: str) -> str:
    """
    fetches the Atlassian Cloud ID for a given Kerberos ID by querying
    the Jira Cloud API using the user's email.
    """
    from collectors.jiraffe.core import JiraConnector
    from osidb.exceptions import JiraConnectionException, JiraUserMappingException

    email = f"{kerberos_id}@redhat.com"
    try:
        connector = JiraConnector()
        users = list(connector.jira_conn.search_users(query=email))
    except Exception:
        logger.error(f"Failed to fetch Jira cloud ID for {kerberos_id}")
        raise JiraConnectionException(f"Unable to connect to Jira for {kerberos_id}")
    if len(users) == 1:
        return users[0].accountId

    # Mutiple results
    users = [u for u in users if u.emailAddress == email]

    if not users:
        raise JiraUserMappingException(f"No Jira User found for {kerberos_id}")
    return users[0].accountId
