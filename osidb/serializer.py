"""
serialize flaw model
"""

import logging
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Tuple, Type

import pghistory
from django.contrib.auth.models import User
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import BadRequest, ValidationError
from django.db import transaction
from django.db.models.manager import BaseManager
from django.utils import timezone
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema_field, extend_schema_serializer
from pghistory.models import Events
from rest_framework import serializers
from rest_framework.serializers import raise_errors_on_nested_writes
from rest_framework.utils import model_meta

from apps.bbsync.mixins import BugzillaSyncMixin
from apps.taskman.constants import JIRA_TASKMAN_AUTO_SYNC_FLAW
from apps.taskman.mixins import JiraTaskSyncMixin
from apps.workflows.serializers import WorkflowModelSerializer
from osidb.acls import ACL
from osidb.mixins import ACLMixinVisibility
from osidb.models import (
    CVSS,
    Affect,
    AffectCVSS,
    AffectV1,
    CollaboratorLabel,
    Flaw,
    FlawAcknowledgment,
    FlawComment,
    FlawCVSS,
    FlawLabel,
    FlawReference,
    Impact,
    Package,
    PackageVer,
    Profile,
    PsUpdateStream,
    Tracker,
    UpstreamData,
)
from osidb.models.affect import NotAffectedJustification
from osidb.signals import signal_pghistory_context
from osidb.sync_manager import SyncManager

from .exceptions import DataInconsistencyException
from .helpers import (
    differ,
    get_bugzilla_api_key,
    get_jira_api_email,
    get_jira_api_key,
)
from .mixins import ACLMixin, Alert, AlertMixin, TrackingMixin

logger = logging.getLogger(__name__)


def parse_fields(fields: List[str]) -> Tuple[List[str], Dict[str, List[str]]]:
    """
    Parse each include/exclude item into list of current level fields
    and dict of next level fields.

    Example:
        [uuid, affects, affects.uuid, affects.trackers.uuid]

        ->

        ["uuid", "affects"]
        {"affects": ["uuid", "trackers.uuid"]}

    """

    current_level_fields = set()
    next_level_fields = defaultdict(set)

    for field in fields:
        if "." in field:
            related_field, next_level_field = field.split(".", maxsplit=1)
            next_level_fields[related_field].add(next_level_field)
        else:
            current_level_fields.add(field)

    return (
        list(current_level_fields),
        {key: list(value) for key, value in next_level_fields.items()},
    )


class IncludeExcludeFieldsMixin(serializers.ModelSerializer):
    """
    Mixin for include/exclude fields logic with nested serializers

    include_fields and exclude_fields are obtained either from request or in case
    of the nested serializer from the context which is passed from the parent
    serializer

    Filtering on parent serializer:
        include_fields=uuid,cve_id

    Filtering on nested serializer:
        include_fields=affects.uuid,affects.trackers

    NOTE: when this serializer is used for API view that view also needs to be
    decorated with either `extend_schema_view` decorator describing the parameters
    manually or use shortcut `include_exclude_fields_extend_schema_view` decorator
    """

    def __init__(self, *args, **kwargs):
        # Instantiate the superclass normally
        super().__init__(*args, **kwargs)

        request = self.context.get("request")

        # Get include/exclude fields from request
        if request:
            include_fields_param = request.query_params.get("include_fields")
            exclude_fields_param = request.query_params.get("exclude_fields")

            include_fields = (
                include_fields_param.split(",") if include_fields_param else []
            )
            exclude_fields = (
                exclude_fields_param.split(",") if exclude_fields_param else []
            )

        # Get include/exclude fields from context passed from parent serializer
        else:
            include_fields = self.context.get("include_fields", [])
            exclude_fields = self.context.get("exclude_fields", [])

        (
            self._include_fields,
            self._next_level_include_fields,
        ) = parse_fields(include_fields)

        (
            self._exclude_fields,
            self._next_level_exclude_fields,
        ) = parse_fields(exclude_fields)

        # Drop fields based on include/exclude fields
        existing_fields = set(self.fields)
        for field_name in existing_fields:
            if not self._is_field_visible(field_name):
                self.fields.pop(field_name, None)

    def _is_field_visible(self, field: str) -> bool:
        """Get field visibility based on include/exclude fields logic"""
        # Field is needed for next level include fields, don't drop it
        if field in self._next_level_include_fields:
            return True

        # Include fields on current level were given and field is not in it, drop it
        elif self._include_fields and field not in self._include_fields:
            return False

        # Field is in exclude fields and not in include fields, drop it
        elif field in self._exclude_fields and field not in self._include_fields:
            return False

        # Include fields on current level were not given however there are
        # next level include fields, drop the field
        elif not self._include_fields and self._next_level_include_fields:
            return False

        else:
            return True


class IncludeMetaAttrMixin(serializers.ModelSerializer):
    """
    Mixin for include meta attr fields logic with nested serializers

    include_meta_attr is obtained either from request or in case
    of the nested serializer from the context which is passed from the parent
    serializer

    Filtering on parent serializer:
        include_meta_attr=bz_id,cwe,checklists

    Filtering on nested serializer:
        include_meta_attr=affects.components,affects.trackers.bz_id

    NOTE: when this serializer is used for API view that view also needs to be
    decorated with either `extend_schema_view` decorator describing the parameters
    manually or use shortcut `include_meta_attr_extend_schema_view` decorator
    """

    def __init__(self, *args, **kwargs):
        # Instantiate the superclass normally
        super().__init__(*args, **kwargs)

        self._include_meta_attr = []
        self._next_level_include_meta_attr = {}

        request = self.context.get("request")

        # Get include meta attr from request
        include_meta_attr = None
        if request:
            include_meta_attr_param = request.query_params.get("include_meta_attr")

            if include_meta_attr_param:
                include_meta_attr = (
                    include_meta_attr_param.split(",")
                    if include_meta_attr_param
                    else []
                )
        # Get include meta attr from context passed from parent serializer
        else:
            include_meta_attr = self.context.get("include_meta_attr")

        if include_meta_attr is not None:
            (
                self._include_meta_attr,
                self._next_level_include_meta_attr,
            ) = parse_fields(include_meta_attr)

        if not self._include_meta_attr:
            # No meta_attr keys specified, drop meta_attr field
            self.fields.pop("meta_attr", None)

    def get_meta_attr(self, obj):
        """Filter meta_attr field based on the given keys to include"""
        meta_attr = obj.meta_attr
        if "*" in self._include_meta_attr:
            return meta_attr
        else:
            return {
                key: value
                for key, value in meta_attr.items()
                if key in self._include_meta_attr
            }


class UpdatedDateTimeField(serializers.DateTimeField):
    def validate_empty_values(self, data):
        """
        skip updated timestamp validation on create
        """
        if self.context["request"].method == "POST":
            return (True, None)
        return super().validate_empty_values(data)


class TrackingMixinSerializer(serializers.ModelSerializer):
    """TrackingMixin class serializer"""

    created_dt = serializers.DateTimeField(read_only=True)
    updated_dt = UpdatedDateTimeField(
        help_text=(
            "The updated_dt timestamp attribute is mandatory "
            "on update as it is used to detect mit-air collisions."
        ),
    )

    class Meta:
        model = TrackingMixin
        fields = ["created_dt", "updated_dt"]
        abstract = True


class SyncToBzBulkEnablementMixinSerializer(serializers.ModelSerializer):
    """Accept the deprecated sync_to_bz parameter for tracker bulk actions."""

    sync_to_bz = serializers.BooleanField(
        required=False,
        write_only=True,
        help_text="Accepted for backwards compatibility; has no effect.",
    )

    class Meta:
        fields = ["sync_to_bz"]
        abstract = True


class BaseSerializer(serializers.ModelSerializer):
    """
    base serializer class which should be inherited by every serializer
    of a model which save method requires any additional parameters

    the reason is that the Django ModelSerializer does not provide any way
    how to pass these parameters through create or update methods and then
    those need to be called multiple times repeating the same actions and
    complicating the whole save machinery
    """

    # TODO rewrite create machinery to use save
    # def create(self, validated_data, *args, **kwargs):

    def update(self, instance, validated_data, *args, **kwargs):
        """
        extended standard Django REST framework update method
        optionally calling save with additional parameters
        """
        raise_errors_on_nested_writes("update", self, validated_data)
        info = model_meta.get_field_info(instance)

        m2m_fields = []
        for attr, value in validated_data.items():
            if attr in info.relations and info.relations[attr].to_many:
                m2m_fields.append((attr, value))
            else:
                setattr(instance, attr, value)

        # the additional arguments to the following save call are the only difference from the original
        # https://github.com/encode/django-rest-framework/blob/3.15.2/rest_framework/serializers.py#L1018
        instance.save(*args, **kwargs)

        for attr, value in m2m_fields:
            field = getattr(instance, attr)
            field.set(value)

        return instance

    class Meta:
        abstract = True


class ACLMixinSerializer(BaseSerializer):
    """
    ACLMixin class serializer
    translates embargoed boolean to ACLs
    """

    embargoed = serializers.BooleanField(
        help_text=(
            "The embargoed boolean attribute is technically read-only as it just indirectly "
            "modifies the ACLs but is mandatory as it controls the access to the resource."
        ),
    )
    visibility = serializers.ChoiceField(
        choices=ACLMixinVisibility,
        read_only=True,
        help_text="The visibility level of the resource based on ACL read groups.",
    )

    class Meta:
        abstract = True
        fields = ["embargoed", "visibility"]
        model = ACLMixin

    def validate_embargoed(self, embargoed: bool):
        acl = ACL.EMBARGO if embargoed else ACL.PUBLIC
        user_groups = [
            group.name for group in self.context["request"].user.groups.all()
        ]

        can_read = any(group in acl.read for group in user_groups)
        can_write = any(group in acl.write for group in user_groups)

        # this is a temporary safeguard with a very simple philosophy that one cannot
        # give access to something (s)he does not have access to but possibly in the future
        # we will want some more clever handling like ProdSec can grant anything etc.
        if not can_read:
            raise serializers.ValidationError(
                f"Cannot provide access without being a member of at least one of the following LDAP group(s): {','.join(acl.read)}"
            )
        if not can_write:
            raise serializers.ValidationError(
                f"Cannot provide access without being a member of at least one of the following LDAP group(s): {','.join(acl.write)}"
            )
        return embargoed

    def create(self, validated_data):
        # let inheritants manually override
        if "acl_read" not in validated_data or "acl_write" not in validated_data:
            self._parse_embargo_request_to_acls(
                validated_data, validated_data["embargoed"]
            )
        return super().create(validated_data)

    def update(self, instance, validated_data, *args, **kwargs):
        self._unembargo_if_requested(validated_data, instance)
        return super().update(instance, validated_data, *args, **kwargs)

    def _parse_embargo_request_to_acls(
        self, validated_data: dict, embargoed: bool
    ) -> None:
        acl = ACL.EMBARGO if embargoed else ACL.PUBLIC
        validated_data["acl_read"] = acl.uuid_read
        validated_data["acl_write"] = acl.uuid_write

    def _unembargo_if_requested(self, validated_data: dict, instance) -> None:
        validated_data["acl_read"] = instance.acl_read
        validated_data["acl_write"] = instance.acl_write
        if validated_data.get("embargoed") is False and instance.is_embargoed:
            self._parse_embargo_request_to_acls(validated_data, False)


class BugzillaAPIKeyMixin:
    """
    simple mixin providing the Bugzilla API key getter to be shared easily
    """

    def get_bz_api_key(self):
        return get_bugzilla_api_key(self.context["request"])


class JiraAPIKeyMixin:
    """
    simple mixin providing the Jira API key getter to be shared easily
    """

    def get_jira_token(self):
        return get_jira_api_key(self.context["request"])

    def get_jira_email(self):
        return get_jira_api_email(self.context["request"])


class AlertSerializer(serializers.ModelSerializer):
    """Alerts indicate some inconsistency in a linked flaw, affect, tracker or other models."""

    parent_uuid = serializers.SerializerMethodField()
    parent_model = serializers.SerializerMethodField()

    class Meta:
        model = Alert
        fields = [
            "uuid",
            "name",
            "description",
            "alert_type",
            "resolution_steps",
            "parent_uuid",
            "parent_model",
        ]

    @extend_schema_field(OpenApiTypes.UUID)
    def get_parent_uuid(self, obj):
        return obj.object_id

    def get_parent_model(self, obj):
        return obj.content_type.model


class AlertMixinSerializer(serializers.ModelSerializer):
    """Serializes the alerts in models that implement AlertMixin."""

    alerts = serializers.SerializerMethodField()

    class Meta:
        model = AlertMixin
        abstract = True
        fields = ["alerts"]

    @extend_schema_field(AlertSerializer(many=True))
    def get_alerts(self, instance):
        if hasattr(instance, "alerts"):
            # Use prefetched alerts
            if isinstance(instance.alerts, list):
                # Already filtered in FlawV1Serializer
                alerts = instance.alerts
            else:
                alerts = [
                    alert
                    for alert in instance.alerts.all()
                    if alert.created_dt >= instance.last_validated_dt
                ]
        else:
            # Fallback to individual query
            alerts = Alert.objects.filter(
                object_id=instance.uuid, created_dt__gte=instance.last_validated_dt
            )

        serializer = AlertSerializer(alerts, many=True, read_only=True)
        return serializer.data


class AuditSerializer(serializers.ModelSerializer):
    pgh_data = serializers.SerializerMethodField()
    pgh_context = serializers.DictField(
        allow_null=True,
        help_text="The context associated with the event.",
    )
    pgh_diff = serializers.DictField(
        help_text="The diff between the previous event of the same label.",
    )

    @extend_schema_field(
        {
            "type": "object",
            "additionalProperties": {},
        }
    )
    def get_pgh_data(self, obj):
        # remove acls from entity snapshot
        data = obj.pgh_data
        data.pop("acl_read")
        data.pop("acl_write")
        return obj.pgh_data

    def to_representation(self, instance):
        representation = super().to_representation(instance)
        # A tracker audit row has the tracker's ACL, not the ACL of each flaw
        # contributing to these historical denormalized values.
        if str(instance.pgh_obj_model).lower() == "osidb.tracker":
            for key in ("pgh_data", "pgh_diff"):
                if not isinstance(representation[key], dict):
                    continue
                for field in ("cve_id", "cve_ids"):
                    representation[key].pop(field, None)
        return representation

    class Meta:
        model = Events
        fields = [
            "pgh_created_at",
            "pgh_slug",
            "pgh_obj_model",
            "pgh_obj_id",
            "pgh_label",
            "pgh_context",
            "pgh_diff",
            "pgh_data",
        ]


class HistoricalEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = Events
        fields = [
            "pgh_created_at",
            "pgh_slug",
            "pgh_label",
            "pgh_context",
            "pgh_diff",
        ]

    def to_representation(self, instance):
        representation = super().to_representation(instance)
        is_tracker = str(getattr(instance, "pgh_obj_model", "")).lower() == (
            "osidb.tracker"
        ) or str(instance.pgh_slug).lower().startswith("osidb.trackeraudit:")
        if is_tracker and isinstance(representation["pgh_diff"], dict):
            for field in ("cve_id", "cve_ids"):
                representation["pgh_diff"].pop(field, None)
        if (
            isinstance(representation["pgh_diff"], dict)
            and "last_validated_dt" in representation["pgh_diff"]
        ):
            representation["pgh_diff"].pop("last_validated_dt")
        return representation


@dataclass(frozen=True)
class HistoryRelation:
    field_name: str
    serializer_class: Type[serializers.Serializer]
    accessor: Callable[[Any], Iterable[Any]]


class HistoryMixinSerializer(serializers.ModelSerializer):
    history_relations: Tuple[HistoryRelation, ...] = ()
    history = serializers.SerializerMethodField()

    @classmethod
    def get_history_model(cls):
        return cls.Meta.model

    @classmethod
    def get_history_relations(cls):
        return cls.history_relations

    def __init__(self, *args, **kwargs):
        # Instantiate the superclass normally
        super().__init__(*args, **kwargs)

        request = self.context.get("request")
        include_history_param = None
        # Get include history from request
        if request:
            include_history_param = request.query_params.get("include_history")
        else:
            include_history_param = self.context.get("include_history")

        if include_history_param is None:
            self.fields.pop("history", None)

    @extend_schema_field(HistoricalEventSerializer(many=True, read_only=True))
    def get_history(self, obj):
        """
        Retrieves history from the context cache for O(1) access,
        or falls back to the N+1 query.
        """
        history_cache = self.context.get("history_cache")

        if history_cache is not None:
            # Construct the key based on the object's model name and PK
            model_name = obj._meta.object_name
            app_name = obj._meta.app_label
            key = f"{app_name}.{model_name}:{obj.pk}"

            history_queryset = history_cache.get(key, [])
        else:
            # Fallback for single-instance endpoints or missing context (N+1 query)
            history_queryset = pghistory.models.Events.objects.tracks(obj)

        serializer = HistoricalEventSerializer(
            instance=history_queryset, many=True, read_only=True
        )
        return [
            event
            for event in serializer.data
            # filter out update events with empty diff as they originally
            # contained only non-user-relevant changes filtered out already
            if event["pgh_label"] != "update" or event["pgh_diff"]
        ]

    class Meta:
        """filter fields"""

        model = Events
        abstract = True
        fields = ["history"]


def populate_visible_tracker_cve_ids(context, tracker_ids):
    """Cache a caller-visible projection, with RLS on all three tables."""
    cache = context.setdefault("visible_tracker_cve_ids", {})
    missing = set(tracker_ids) - cache.keys() - {None}
    if not missing:
        return
    cache.update({pk: [] for pk in missing})
    rows = (
        Flaw.objects.filter(
            affects__tracker_id__in=missing,
            affects__tracker__acl_read__isnull=False,
        )
        .exclude(cve_id__isnull=True)
        .exclude(cve_id="")
        .order_by("affects__tracker_id", "cve_id")
        .values_list("affects__tracker_id", "cve_id")
        .distinct()
    )
    for tracker_id, cve_id in rows:
        cache[tracker_id].append(cve_id)


class TrackerListSerializer(serializers.ListSerializer):
    """Batch linked CVEs while retaining RLS on all joined tables."""

    def to_representation(self, data):
        trackers = list(data.all() if isinstance(data, BaseManager) else data)
        if "cve_id" in self.child.fields or "cve_ids" in self.child.fields:
            populate_visible_tracker_cve_ids(self.context, (t.pk for t in trackers))
        return super().to_representation(trackers)


@extend_schema_serializer(deprecate_fields=["sync_to_bz", "cve_id"])
class TrackerSerializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    BugzillaAPIKeyMixin,
    IncludeExcludeFieldsMixin,
    IncludeMetaAttrMixin,
    JiraAPIKeyMixin,
    TrackingMixinSerializer,
    SyncToBzBulkEnablementMixinSerializer,
):
    """Tracker serializer"""

    # All currently used keys in Tracker.meta_attr used for SwaggerUI population,
    # whenever we introduce new key, which users might be interested in, we should
    # add it to this tuple.
    #
    # See osidb/helpers.py::get_unique_meta_attr_keys for listing all existing keys
    # in the DB
    META_ATTR_KEYS = (
        "bz_id",
        "owner",
        "qe_owner",
        "ps_component",
        "ps_module",
        "ps_update_stream",
        "resolution",
        "not_affected_justification",
        "status",
        "resolved_dt",
    )
    errata = serializers.SerializerMethodField()
    meta_attr = serializers.SerializerMethodField()
    cve_id = serializers.SerializerMethodField(
        allow_null=True, help_text="Deprecated; the first visible CVE ID, or null."
    )
    cve_ids = serializers.SerializerMethodField(
        help_text="Sorted, distinct CVE IDs of linked flaws visible to the caller."
    )

    @extend_schema_field(serializers.ListField(child=serializers.CharField()))
    def get_cve_ids(self, obj):
        # Do not use the legacy stored scalar, which is not caller-specific.
        cache = self.context.setdefault("visible_tracker_cve_ids", {})
        if obj.pk not in cache:
            cache[obj.pk] = list(
                Flaw.objects.filter(
                    affects__tracker_id=obj.pk,
                    affects__tracker__acl_read__isnull=False,
                )
                .exclude(cve_id__isnull=True)
                .exclude(cve_id="")
                .order_by("cve_id")
                .values_list("cve_id", flat=True)
                .distinct()
            )
        return cache[obj.pk]

    @extend_schema_field(OpenApiTypes.STR)
    def get_cve_id(self, obj):
        cve_ids = self.get_cve_ids(obj)
        return cve_ids[0] if cve_ids else None

    @extend_schema_field(
        {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "et_id": {"type": "integer"},
                    "advisory_name": {"type": "string"},
                    "shipped_dt": {
                        "type": "string",
                        "format": "date-time",
                        "nullable": True,
                    },
                    "created_dt": {"type": "string", "format": "date-time"},
                    "updated_dt": {"type": "string", "format": "date-time"},
                },
            },
        }
    )
    def get_errata(self, obj):
        return []

    @extend_schema_field(
        {
            "type": "object",
            "properties": {key: {"type": "string"} for key in META_ATTR_KEYS},
        }
    )
    def get_meta_attr(self, obj):
        return super().get_meta_attr(obj)

    class Meta:
        """filter fields"""

        model = Tracker
        list_serializer_class = TrackerListSerializer
        fields = (
            [
                "affects",
                "cve_id",
                "cve_ids",
                "errata",
                "external_system_id",
                "meta_attr",
                "ps_update_stream",
                "status",
                "resolution",
                "not_affected_justification",
                "type",
                "uuid",
                "special_handling",
                "resolved_dt",
                "ps_component",
            ]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
            + SyncToBzBulkEnablementMixinSerializer.Meta.fields
        )
        read_only_fields = [
            "external_system_id",
            "status",
            "type",
            "resolution",
            "not_affected_justification",
            "special_handling",
            "resolved_dt",
            "ps_component",
        ]

    @staticmethod
    def _check_existing_trackers(affects, tracker=None):
        # Lock in a fixed order so competing requests cannot both pass the check.
        for affect in (
            Affect.objects.select_for_update()
            .filter(pk__in=[affect.pk for affect in affects])
            .order_by("pk")
        ):
            existing = affect.tracker
            if existing and existing != tracker:
                raise serializers.ValidationError(
                    {
                        "affects": f"Affect {affect.uuid} ({affect.ps_update_stream}/{affect.ps_component}) already has tracker {existing.uuid} ({existing.external_system_id})."
                    }
                )

    @transaction.atomic
    def create(self, validated_data):
        """
        perform the tracker instance creation
        """
        ############################
        # 1) prepare prerequisites #
        ############################

        # transform the embargoed status to the ACLs
        self._parse_embargo_request_to_acls(validated_data, validated_data["embargoed"])

        try:
            # determine the tracker type from the PS update stream
            ps_update_stream = PsUpdateStream.objects.get(
                name=validated_data["ps_update_stream"]
            )
            validated_data["type"] = Tracker.BTS2TYPE[
                ps_update_stream.ps_module.bts_name
            ]
        except PsUpdateStream.DoesNotExist:
            raise serializers.ValidationError(
                {
                    "ps_update_stream": "Tracker must be associated with a valid PS update stream"
                }
            )

        affects = validated_data.pop("affects", [])
        self._check_existing_trackers(affects)
        validated_data.pop("sync_to_bz", None)
        tracker = self.Meta.model(**validated_data)

        #########################
        # 2) pre-create actions #
        #########################

        # create new tracker instance in the local DB first
        # so we can create the links before the backend sync

        # Alerts will be created after links and timestamps are
        # generated by BTS and will be fixed during synchronization
        TIMEZONE = timezone.get_current_timezone()
        tracker.created_dt = timezone.datetime(1970, 1, 1, tzinfo=TIMEZONE)
        tracker.updated_dt = timezone.datetime(1970, 1, 1, tzinfo=TIMEZONE)
        if len(affects) > 0:
            tracker.ps_component = affects[0].ps_component
        else:
            tracker.ps_component = ""
        tracker.save(no_alerts=True, auto_timestamps=False)
        # create affect-tracker links
        for affect in affects:
            affect.tracker = tracker
            with affect.defer_flaw_save():
                affect.save(no_alerts=True, raise_validation_error=False)

        # Workflow checks tracker links, not the fields populated by external sync.
        flaw_ids = {affect.flaw_id for affect in affects}
        flaws = Flaw.objects.in_bulk(flaw_ids)
        if len(flaws) != len(flaw_ids):
            raise serializers.ValidationError(
                {"affects": "An affected flaw is not accessible."}
            )
        for flaw in flaws.values():
            with signal_pghistory_context(
                "update_local_updated_dt_affect",
                sender=Affect,
                instance=[
                    str(affect.uuid) for affect in affects if affect.flaw_id == flaw.pk
                ],
            ):
                flaw.save(
                    auto_timestamps=False, no_alerts=True, raise_validation_error=False
                )

        #####################
        # 3) create actions #
        #####################
        tracker.save(
            # the serializer does not care for the backend system
            # therefore at this point we simply require both secrets
            bz_api_key=self.get_bz_api_key(),
            jira_token=self.get_jira_token(),
            jira_email=self.get_jira_email(),
        )

        return tracker

    @transaction.atomic
    def update(self, tracker, validated_data):
        """
        perform the tracker instance update
        """
        ############################
        # 1) prepare prerequisites #
        ############################

        self._unembargo_if_requested(validated_data, tracker)

        #########################
        # 2) pre-update actions #
        #########################

        validated_data.pop("sync_to_bz", None)
        old_affects = set(tracker.affects.all())
        new_affects = set(validated_data.pop("affects", []))

        removed_affects = old_affects - new_affects
        added_affects = new_affects - old_affects
        self._check_existing_trackers(new_affects, tracker)

        # if the tracker doesn't have any ps_components, reject attempts
        # to add new affects
        tracker_ps_component = (
            Tracker.objects.filter(uuid=tracker.uuid)
            .values_list("ps_component", flat=True)
            .first()
        )

        if not tracker_ps_component and added_affects:
            raise serializers.ValidationError(
                {
                    "affects": f"PS component for Tracker ID {tracker.external_system_id}"
                    " is missing, and therefore it is not "
                    "valid to add any new affects to it"
                }
            )

        for affect in added_affects:
            affect_ps_component = affect.ps_component
            if affect_ps_component != tracker_ps_component:
                raise serializers.ValidationError(
                    {
                        "affects": f"Tracker PS component {tracker_ps_component} does not correspond "
                        f"to the related affect's PS component {affect_ps_component}"
                    }
                )

        # Remove tracker from affects that are no longer associated
        for affect in removed_affects:
            affect.tracker = None
            with affect.defer_flaw_save():
                affect.save()

        # Add tracker to newly associated affects
        for affect in added_affects:
            affect.tracker = tracker

            with affect.defer_flaw_save():
                affect.save()

        #####################
        # 3) update actions #
        #####################

        tracker.refresh_from_db()

        for attr, value in validated_data.items():
            setattr(tracker, attr, value)

        # Workflow checks tracker links, not the fields populated by external sync.
        flaw_ids = {affect.flaw_id for affect in removed_affects | added_affects}
        flaws = Flaw.objects.in_bulk(flaw_ids)
        if len(flaws) != len(flaw_ids):
            raise serializers.ValidationError(
                {"affects": "An affected flaw is not accessible."}
            )
        for flaw in flaws.values():
            with signal_pghistory_context(
                "update_local_updated_dt_affect",
                sender=Affect,
                instance=[
                    str(affect.uuid)
                    for affect in removed_affects | added_affects
                    if affect.flaw_id == flaw.pk
                ],
            ):
                flaw.save(
                    auto_timestamps=False, no_alerts=True, raise_validation_error=False
                )

        tracker.save(
            bz_api_key=self.get_bz_api_key(),
            jira_token=self.get_jira_token(),
            jira_email=self.get_jira_email(),
            auto_timestamps=False,
        )

        return tracker


@extend_schema_serializer(exclude_fields=["external_system_id"])
class TrackerPostSerializer(TrackerSerializer):
    # extra serializer for POST request to exclude
    # not yet existing but otherwise mandatory fields
    # and make the PS update stream a mandatory field
    ps_update_stream = serializers.CharField(max_length=100, required=True)


class CommentSerializer(AlertMixinSerializer, TrackingMixinSerializer):
    """FlawComment serializer for use by FlawSerializer"""

    class Meta:
        """filter fields"""

        model = FlawComment
        fields = (
            [
                "uuid",
                "text",
                "external_system_id",
                "creator",
                "is_private",
            ]
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
        )


class BugzillaBareSyncMixinSerializer(BugzillaAPIKeyMixin, serializers.ModelSerializer):
    """
    Serializer mixin class implementing special handling of model saving
    required to perform Bugzilla sync as part of the save procedure.
    This class is intended for serializer classes that instantiate and update
    the models themselves and only need the mixin for the special bugzilla sync
    save behavior.
    """

    def create(self, instance):
        """
        Sync the already-created instance to bugzilla and sync&save it back to
        the database.
        """
        instance.save(bz_api_key=self.get_bz_api_key())
        return instance

    def update(self, instance):
        """
        Sync the already-created instance to bugzilla and sync&save it back to
        the database.
        """
        instance.save(bz_api_key=self.get_bz_api_key())
        return instance

    class Meta:
        model = BugzillaSyncMixin
        abstract = True


class BugzillaSyncMixinSerializer(BaseSerializer, BugzillaAPIKeyMixin):
    """
    serializer mixin class implementing special handling of the models
    which need to perform Bugzilla sync as part of the save procedure
    """

    def create(self, validated_data):
        """
        perform the ordinary instance create
        with providing BZ API key while saving
        """
        skip_bz_sync = validated_data.pop("skip_bz_sync", False)

        instance = super().create(validated_data)
        if not skip_bz_sync:
            instance.bzsync(bz_api_key=self.get_bz_api_key())
        return instance

    def update(self, instance, validated_data, *args, **kwargs):
        """
        perform the ordinary instance update
        with providing BZ API key while saving
        """
        if not validated_data.pop("skip_bz_sync", False):
            kwargs["bz_api_key"] = self.get_bz_api_key()

        return super().update(instance, validated_data, *args, **kwargs)

    class Meta:
        model = BugzillaSyncMixin
        abstract = True


class JiraTaskSyncMixinSerializer(BaseSerializer, JiraAPIKeyMixin):
    """
    serializer mixin class implementing special handling of the models
    which need to perform Jira sync as part of the save procedure
    """

    def create(self, validated_data):
        """
        perform the ordinary instance create
        with providing Jira token while saving
        """
        instance = super().create(validated_data)
        if JIRA_TASKMAN_AUTO_SYNC_FLAW:
            instance.tasksync(
                jira_token=self.get_jira_token(),
                jira_email=self.get_jira_email(),
                force_creation=True,
            )
        return instance

    def update(self, instance, validated_data, *args, **kwargs):
        """
        perform the ordinary instance create
        with providing Jira token while saving
        """
        if JIRA_TASKMAN_AUTO_SYNC_FLAW:
            kwargs["jira_token"] = self.get_jira_token()
            kwargs["jira_email"] = self.get_jira_email()

        return super().update(instance, validated_data, *args, **kwargs)

    class Meta:
        model = JiraTaskSyncMixin
        abstract = True


class AbstractCVSSSerializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    IncludeExcludeFieldsMixin,
    TrackingMixinSerializer,
):
    """Abstract serializer for FlawCVSS and AffectCVSS serializer"""

    cvss_version = serializers.ChoiceField(choices=CVSS.CVSSVersion, source="version")
    score = serializers.FloatField(read_only=True)
    comment = serializers.CharField(required=False, allow_null=True, allow_blank=True)
    issuer = serializers.ChoiceField(
        choices=CVSS.CVSSIssuer, default=CVSS.CVSSIssuer.REDHAT
    )

    class Meta:
        abstract = True
        fields = (
            # Also add "affect" or "flaw" for AffectCVSS or FlawCVSS
            ["comment", "cvss_version", "issuer", "score", "uuid", "vector"]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
        )


class AffectCVSSSerializer(
    AbstractCVSSSerializer,
    JiraAPIKeyMixin,
):
    """AffectCVSS serializer"""

    cvss_version = serializers.ChoiceField(
        choices=AffectCVSS.CVSSVersion, source="version"
    )

    class Meta:
        """filter fields"""

        model = AffectCVSS
        fields = ["affect"] + AbstractCVSSSerializer.Meta.fields

    def update(self, instance, validated_data):
        """Handles CVSS update and sync with Jira trackers if needed."""
        old_cvss = AffectCVSS.objects.get(uuid=instance.uuid)
        new_cvss = super().update(instance, validated_data)
        self.update_tracker(old_cvss, new_cvss)
        return new_cvss

    def update_tracker(self, old_cvss, new_cvss):
        """
        Updates the related Jira tracker if needed.
        """
        if old_cvss is not None and not differ(
            old_cvss, new_cvss, ["score", "vector", "issuer"]
        ):
            return
        new_cvss.sync_to_trackers(
            jira_token=self.get_jira_token(), jira_email=self.get_jira_email()
        )


@extend_schema_serializer(exclude_fields=["affect", "updated_dt"])
class AffectCVSSPostSerializer(AffectCVSSSerializer):
    # Extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise.
    # Flaw shouldn't be required in the body (already included in the path).
    pass


@extend_schema_serializer(exclude_fields=["affect"])
class AffectCVSSPutSerializer(AffectCVSSSerializer):
    # Extra serializer for PUT request because affect shouldn't be
    # required in the body (already included in the path).
    pass


class AffectCVSSV2Serializer(AbstractCVSSSerializer):
    issuer = serializers.ChoiceField(choices=CVSS.CVSSIssuer, read_only=True)

    def create(self, validated_data: dict) -> AffectCVSS:
        validated_data["issuer"] = AffectCVSS.CVSSIssuer.REDHAT
        return super().create(validated_data)

    class Meta:
        model = AffectCVSS
        fields = ["affect"] + AbstractCVSSSerializer.Meta.fields


@extend_schema_serializer(exclude_fields=["affect", "updated_dt"])
class AffectCVSSV2PostSerializer(AffectCVSSV2Serializer): ...


@extend_schema_serializer(exclude_fields=["affect"])
class AffectCVSSV2PutSerializer(AffectCVSSV2Serializer): ...


class AffectListSerializer(serializers.ListSerializer):
    """Batch tracker CVEs for an affect page or a flaw's nested affects."""

    def to_representation(self, data):
        affects = list(data.all() if isinstance(data, BaseManager) else data)
        included = set(self.child._next_level_include_fields.get("tracker", []))
        excluded = set(self.child._next_level_exclude_fields.get("tracker", []))
        cve_fields = {"cve_id", "cve_ids"}
        needs_cves = (
            bool(included & cve_fields) if included else not cve_fields <= excluded
        )
        if "tracker" in self.child.fields and needs_cves:
            populate_visible_tracker_cve_ids(
                self.context, (affect.tracker_id for affect in affects)
            )
        return super().to_representation(affects)


class AffectSerializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    BugzillaSyncMixinSerializer,
    TrackingMixinSerializer,
    IncludeExcludeFieldsMixin,
    IncludeMetaAttrMixin,
    JiraAPIKeyMixin,
    HistoryMixinSerializer,
):
    """Affect serializer"""

    # All currently used keys in Affect.meta_attr used for SwaggerUI population,
    # whenever we introduce new key, which users might be interested in, we should
    # add it to this tuple.
    #
    # See osidb/helpers.py::get_unique_meta_attr_keys for listing all existing keys
    # in the DB
    META_ATTR_KEYS = (
        "affectedness",
        "component",
        "cve_id",
        "impact",
        "module_name",
        "module_stream",
        "ps_update_stream",
        "ps_component",
        "ps_module",
        "ps_product",
        "resolution",
    )

    tracker = serializers.SerializerMethodField(allow_null=True)
    meta_attr = serializers.SerializerMethodField()
    cvss_scores = AffectCVSSSerializer(many=True, read_only=True)
    created_by = serializers.CharField(read_only=True)
    updated_by = serializers.CharField(read_only=True)
    assist_meta = serializers.JSONField(allow_null=True, default=None)
    # at least one of ps_component or purl is required
    ps_component = serializers.CharField(
        max_length=255, allow_blank=True, allow_null=True, default=""
    )
    ps_module = serializers.CharField(read_only=True)
    team = serializers.CharField(read_only=True)
    purl = serializers.CharField(allow_blank=True, allow_null=True, default="")
    resolved_dt = serializers.DateTimeField(read_only=True, allow_null=True)
    cve_id = serializers.CharField(allow_blank=True, read_only=True)
    delegated_not_affected_justification = serializers.ChoiceField(
        choices=NotAffectedJustification,
        read_only=True,
    )
    affectedness_explanation = serializers.CharField(read_only=True)
    labels = serializers.ListField(child=serializers.CharField(), read_only=True)

    @extend_schema_field(
        {
            "type": "object",
            "properties": {key: {"type": "string"} for key in META_ATTR_KEYS},
        }
    )
    def get_meta_attr(self, obj):
        return super().get_meta_attr(obj)

    @extend_schema_field(TrackerSerializer())
    def get_tracker(self, obj):
        """tracker serializer getter"""
        try:
            tracker = obj.tracker
        except Tracker.DoesNotExist:
            # The affect can be visible while its tracker is hidden by RLS.
            return None
        if tracker is None:
            return None

        context = {
            "include_fields": self._next_level_include_fields.get("tracker", []),
            "exclude_fields": self._next_level_exclude_fields.get("tracker", []),
            "include_meta_attr": self._next_level_include_meta_attr.get("tracker", []),
        }
        context["visible_tracker_cve_ids"] = self.context.setdefault(
            "visible_tracker_cve_ids", {}
        )
        if "history_cache" in self.context:
            context["history_cache"] = self.context["history_cache"]

        serializer = TrackerSerializer(
            instance=tracker, read_only=True, context=context
        )
        return serializer.data

    class Meta:
        """filter fields"""

        model = Affect
        list_serializer_class = AffectListSerializer
        fields = (
            [
                "uuid",
                "flaw",
                "affectedness",
                "resolution",
                "ps_update_stream",
                "ps_module",
                "cve_id",
                "ps_product",
                "team",
                "ps_component",
                "impact",
                "tracker",
                "meta_attr",
                "delegated_resolution",
                "cvss_scores",
                "purl",
                "subpackage_purls",
                "not_affected_justification",
                "delegated_not_affected_justification",
                "affectedness_explanation",
                "resolved_dt",
                "labels",
                "created_by",
                "updated_by",
                "assist_meta",
            ]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
            + HistoryMixinSerializer.Meta.fields
        )

    def update(self, new_affect, validated_data):
        """
        perform the affect instance update
        with any necessary extra actions
        """
        #########################
        # 1) pre-update actions #
        #########################

        # store the old affect for the later comparison
        old_affect = Affect.objects.get(uuid=new_affect.uuid)

        #####################
        # 2) update actions #
        #####################

        # perform regular affect update
        new_affect = super().update(new_affect, validated_data)

        ##########################
        # 3) post-update actions #
        ##########################

        # update trackers if needed
        self.update_tracker(old_affect, new_affect)

        #####################
        # 4) return updated #
        #####################

        return new_affect

    def update_tracker(self, old_affect, new_affect):
        """
        update the related tracker if needed
        """
        # no tracker updates for community affects
        # because it was requested not to spam them
        if old_affect.is_community:
            return

        if (tracker := new_affect.tracker) is None:
            # No tracker to update
            return

        promote = False
        # we only need to sync the tracker when crucial attributes change
        #
        # in the case of impact we should ideally check whether the change actually
        # changes the tracker aggregated impact (in cases of multi-flaw trackers)
        # but that drastically increases the code complexity and brings only a little
        # value - would prevent a rare extra update attempt without any real effect
        if not differ(old_affect, new_affect, ["flaw", "ps_component"]) and Impact(
            old_affect.impact
        ) == Impact(new_affect.impact):
            # regenerate tracker on affect promotion from NEW to
            # other value to remove the validation-requested label
            if not (
                old_affect.affectedness
                == Affect.AffectAffectedness.NEW
                != new_affect.affectedness
            ):
                return

            promote = True  # remember to only regenarate Jira trackers

        # no tracker updates for the closed ones
        # unless unembargoing a closed tracker
        is_unembargoing = (
            old_affect.flaw.is_embargoed and not new_affect.flaw.is_embargoed
        )
        if tracker.is_closed and not is_unembargoing:
            return

        # only Jira trackers are regenerated on affect promotion
        if promote and tracker.type != Tracker.TrackerType.JIRA:
            return

        # perform the tracker update
        # could be done async eventually
        tracker.save(
            # the serializer does not care for the backend system
            # therefore at this point we simply require both secrets
            bz_api_key=self.get_bz_api_key(),
            jira_token=self.get_jira_token(),
            jira_email=self.get_jira_email(),
            # do not raise validation errors here as the tracker is not what
            # the user touches which would make the errors hard to understand
            raise_validation_error=False,
        )


@extend_schema_serializer(exclude_fields=["updated_dt"])
class AffectPostSerializer(AffectSerializer):
    # extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise
    pass


class AffectPutSerializer(AffectSerializer):
    # extra serializer for update (PUT/PATCH) requests
    # to prohibit the users from changing the parent flaw
    flaw = serializers.PrimaryKeyRelatedField(
        queryset=Flaw.objects.all(), required=False
    )

    def to_internal_value(self, data):
        # ignore any submitted parent flaw entirely: strip it from the input
        # before field validation so a nonexistent / deleted / malformed flaw
        # ID does not reject the request (the affect is permanently bound to
        # its flaw). The flaw field stays defined on the serializer so the
        # unique-together validator falls back to the stored parent flaw on
        # updates instead of validating against the submitted one.
        if isinstance(data, Mapping) and "flaw" in data:
            data = data.copy()
            data.pop("flaw")
        return super().to_internal_value(data)


@extend_schema_serializer()
class AffectBulkPutSerializer(AffectPutSerializer):
    # extra serializer for a single instance within a bulk PUT request
    # as it needs UUID to be a part of each Affect's object.
    META_ATTR_KEYS = tuple(AffectSerializer.META_ATTR_KEYS + ("uuid",))
    uuid = serializers.UUIDField(
        required=True,
    )

    class Meta:
        model = Affect
        fields = AffectSerializer.Meta.fields + ["uuid"]


class AffectBulkPostPutResponseSerializer(serializers.Serializer):
    # Extra serializer for drf-spectacular to describe format of bulk POST & PUT response.
    results = AffectSerializer(many=True)
    failed = serializers.ListField(child=serializers.DictField(), default=list)


class AffectV1Serializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    TrackingMixinSerializer,
    IncludeExcludeFieldsMixin,
    IncludeMetaAttrMixin,
    HistoryMixinSerializer,
):
    """Read-only serializer for the AffectV1 database view."""

    META_ATTR_KEYS = AffectSerializer.META_ATTR_KEYS

    trackers = serializers.SerializerMethodField()
    meta_attr = serializers.SerializerMethodField()
    ps_product = serializers.CharField(read_only=True)
    ps_component = serializers.CharField(read_only=True)
    purl = serializers.CharField(read_only=True)
    resolved_dt = serializers.DateTimeField(read_only=True, allow_null=True)
    cvss_scores = serializers.SerializerMethodField()
    cve_id = serializers.CharField(allow_blank=True, read_only=True)

    @extend_schema_field(
        {
            "type": "object",
            "properties": {key: {"type": "string"} for key in META_ATTR_KEYS},
        }
    )
    def get_meta_attr(self, obj):
        return super().get_meta_attr(obj)

    @extend_schema_field(TrackerSerializer(many=True))
    def get_trackers(self, obj):
        # Use pre-queried list when present
        tracker_list = self.context.get("tracker_list_by_uuid")
        if tracker_list is not None:
            tracker_uuids_by_affect = self.context.get("tracker_uuids_by_affect")
            if tracker_uuids_by_affect is not None:
                uuids = tracker_uuids_by_affect.get(str(obj.uuid), [])
            else:
                uuids = (
                    Affect.objects.filter(uuid=obj.uuid)
                    .exclude(tracker__isnull=True)
                    .values_list("tracker__uuid", flat=True)
                    .distinct()
                )
            return [
                tracker_list[str(uuid)] for uuid in uuids if str(uuid) in tracker_list
            ]

        context = {
            "include_fields": self._next_level_include_fields.get("trackers", []),
            "exclude_fields": self._next_level_exclude_fields.get("trackers", []),
            "include_meta_attr": self._next_level_include_meta_attr.get("trackers", []),
        }
        context["visible_tracker_cve_ids"] = self.context.setdefault(
            "visible_tracker_cve_ids", {}
        )
        if "history_cache" in self.context:
            context["history_cache"] = self.context["history_cache"]

        serializer = TrackerV1Serializer(
            instance=obj.trackers.all(), many=True, read_only=True, context=context
        )
        return serializer.data

    def get_cvss_scores(self, obj):
        """
        Takes the JSON data from the view's cvss_scores field
        and serializes it using the existing AffectCVSSSerializer.
        """
        # Use pre-queried list when present
        cvss_list = self.context.get("cvss_list_by_uuid")
        if cvss_list is not None:
            uuids = getattr(obj, "all_cvss_score_ids", None) or []
            return [cvss_list[uuid] for uuid in uuids if uuid in cvss_list]

        if not obj.all_cvss_score_ids:
            return []
        cvss_objects = AffectCVSS.objects.filter(uuid__in=obj.all_cvss_score_ids)

        return AffectCVSSSerializer(
            instance=cvss_objects, many=True, context=self.context
        ).data

    class Meta:
        model = AffectV1
        fields = (
            [
                "uuid",  # This is aliased as 'id' in the model but we can expose it as uuid
                "flaw",
                "affectedness",
                "resolution",
                "ps_module",
                "cve_id",
                "ps_product",
                "ps_component",
                "impact",
                "trackers",
                "meta_attr",
                "delegated_resolution",
                "cvss_scores",
                "purl",
                "not_affected_justification",
                "delegated_not_affected_justification",
                "resolved_dt",
            ]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
            + HistoryMixinSerializer.Meta.fields
        )


class TrackerV1Serializer(TrackerSerializer):
    """Serializer for the tracker model adapted to affects v1"""

    affects = serializers.SerializerMethodField()

    @extend_schema_field(
        {
            "type": "array",
            "items": {"type": "string", "format": "uuid"},
        }
    )
    def get_affects(self, obj):
        # Use pre-queried list when present
        affect_list = self.context.get("affects_by_tracker")
        if affect_list is not None:
            return affect_list.get(obj.uuid, [])

        return (
            Affect.objects.filter(tracker__uuid=obj.uuid)
            .values_list("uuid", flat=True)
            .distinct()
        )


class PackageVerSerializer(serializers.ModelSerializer):
    """
    PackageVer model serializer for read-only use in FlawSerializer via
    PackageVerSerializer.
    """

    class Meta:
        model = PackageVer
        fields = ["version"]


class PackageSerializer(AlertMixinSerializer):
    """package_versions (Package model) serializer for read-only use in FlawSerializer."""

    versions = PackageVerSerializer(many=True)

    class Meta:
        model = Package
        fields = ["package", "versions"] + AlertMixinSerializer.Meta.fields


# Written with Claude Code (claude-opus-5).
def tracker_ids_by_flaw(flaw_ids):
    """
    Map flaw UUID (str) -> set of Tracker external system IDs, in a single query.

    Lets the computed `trackers` field be serialized for a whole page of flaws
    without issuing one query per flaw (OSIDB-5681).
    """
    mapping = defaultdict(set)
    if not flaw_ids:
        return mapping

    # Important: the default Affect manager adds heavy annotations/subqueries,
    # so go through the base manager. order_by() clears Affect.Meta.ordering,
    # which would otherwise be folded into the DISTINCT.
    rows = (
        Affect._base_manager.filter(flaw_id__in=flaw_ids, tracker__isnull=False)
        .values_list("flaw_id", "tracker__external_system_id")
        .order_by()
        .distinct()
    )
    for flaw_id, external_system_id in rows:
        mapping[str(flaw_id)].add(external_system_id)
    return mapping


@extend_schema_field({"type": "array", "items": {"type": "string"}})
class FlawAffectsTrackersField(serializers.Field):
    """All Tracker keys from all Flaw Affects are serialized into one list"""

    def to_representation(self, value):
        # Important: the default Affect manager adds heavy annotations/subqueries.
        # For just listing tracker IDs we want a minimal query, unless affects were
        # already prefetched (in which case reuse the prefetched objects).
        prefetched = getattr(value, "_prefetched_objects_cache", {})
        if "affects" in prefetched:
            return list(
                {
                    affect.tracker.external_system_id
                    for affect in value.affects.all()
                    if affect.tracker
                }
            )

        # A page of flaws is batched up-front by FlawListSerializer.
        batched = self.context.get("trackers_by_flaw")
        if batched is not None:
            return list(batched.get(str(value.pk), set()))

        return list(
            set(
                Affect._base_manager.filter(flaw_id=value.pk, tracker__isnull=False)
                .values_list("tracker__external_system_id", flat=True)
                .distinct()
            )
        )


class FlawListSerializer(serializers.ListSerializer):
    """
    ListSerializer for FlawSerializer that batches per-flaw lookups across a page.

    Without this, the computed `trackers` field issues one query per flaw whenever
    the affects prefetch is absent, which happens when the request excludes affects
    or when IncludeFieldsFilterSet discards the prefetch because `trackers` is not
    a Flaw model field (OSIDB-5681).
    """

    def to_representation(self, data):
        instances = list(data)

        # The common flaw-list path has already prefetched its affects. Reuse
        # those IDs to batch nested tracker CVEs across the entire page.
        affect_includes = self.child._next_level_include_fields.get("affects", [])
        affect_excludes = self.child._next_level_exclude_fields.get("affects", [])
        cve_paths = {
            "tracker",
            "tracker.cve_id",
            "tracker.cve_ids",
            "trackers",
            "trackers.cve_id",
            "trackers.cve_ids",
        }
        trackers_requested = (
            bool(set(affect_includes) & cve_paths)
            if affect_includes
            else "tracker" not in affect_excludes and "trackers" not in affect_excludes
        )
        if (
            "affects" in self.child.fields
            and trackers_requested
            and instances
            and all(
                "affects" in getattr(flaw, "_prefetched_objects_cache", {})
                for flaw in instances
            )
        ):
            populate_visible_tracker_cve_ids(
                self.context,
                (
                    affect.tracker_id
                    for flaw in instances
                    for affect in flaw._prefetched_objects_cache["affects"]
                ),
            )

        # the field is dropped by IncludeExcludeFieldsMixin when not requested,
        # in which case there is nothing to batch
        if "trackers" in self.child.fields:
            # flaws whose affects are already prefetched are served from memory
            pending = [
                flaw.pk
                for flaw in instances
                if "affects" not in getattr(flaw, "_prefetched_objects_cache", {})
            ]
            if pending:
                self.child.context["trackers_by_flaw"] = tracker_ids_by_flaw(pending)

        return super().to_representation(instances)


class FlawAcknowledgmentSerializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    IncludeExcludeFieldsMixin,
    TrackingMixinSerializer,
):
    """FlawAcknowledgment serializer"""

    # The field may be blank, but it must be provided to preserve the
    # acknowledgment's uniqueness and API contract.
    affiliation = serializers.CharField(max_length=255, allow_blank=True, required=True)

    class Meta:
        """filter fields"""

        model = FlawAcknowledgment
        fields = (
            ["name", "affiliation", "from_upstream", "flaw", "uuid"]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
        )


@extend_schema_serializer(exclude_fields=["flaw"])
class FlawAcknowledgmentPutSerializer(FlawAcknowledgmentSerializer):
    # Extra serializer for PUT request because flaw shouldn't be
    # required in the body (already included in the path).
    pass


@extend_schema_serializer(exclude_fields=["flaw", "updated_dt"])
class FlawAcknowledgmentPostSerializer(FlawAcknowledgmentSerializer):
    # Extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise.
    # Flaw shouldn't be required in the body (already included in the path).
    pass


class FlawVersionSerializer(
    IncludeExcludeFieldsMixin,
):
    """PackageVer serializer used by FlawPackageVersionSerializer."""

    class Meta:
        model = PackageVer
        fields = ["version"]


class FlawPackageVersionSerializerMixin:
    """
    This mixin enables FlawPackageVersionSerializer to insert Package (and
    nested PackageVer) deserialization into the MRO between ACLMixinSerializer
    and BugzillaBareSyncMixinSerializer.

    Performs deserialization of PackageVer nested within Package because
    Django doesn't provide out-of-the-box nested write serialization.
    """

    def create(self, validated_data):
        """
        Handles POST HTTP to add one or more package versions to the specified Flaw.

        # - Package and version are treated as a unit, so even if the given
        #   package name is already tracked, the version(s) provided in the
        #   request are added.
        # - If a package & version already exist, it is not touched and the POST
        #   request returns the UUID of the respective Package object.
        # - If a package already exists, but some of the versions provided in the
        #   request don't, the Package object is preserved, its existing versions
        #   are preserved and the versions provided in the request are added.
        """

        # NOTE: This method needs to have _apply_acls() from
        #       FlawPackageVersionACLMixinSerializer.create() already executed at this point.
        #       This is ensured by the MRO of
        #       FlawPackageVersionSerializer.create().

        versions = validated_data.pop("versions")

        package_instance = Package.objects.create_package(**validated_data)
        for version in versions:
            version = version["version"]
            PackageVer.objects.get_or_create(
                version=version,
                package=package_instance,
            )

        # NOTE: Bugzilla sync needs to have the equivalent of these 2 lines from
        #       BugzillaBareSyncMixinSerializer.create() executed before the return:
        #           bzkey = self._BugzillaBareSyncMixinSerializer__get_bz_api_key()
        #           package_instance.save(bz_api_key=bzkey)
        #       This is ensured by the MRO of
        #       FlawPackageVersionSerializer.create() and the following line:
        package_instance = super().create(package_instance)

        return package_instance

    def update(self, retrieved_package_instance, validated_data):
        """
        Handles PUT HTTP to perform update of the requested Package instance and of
        the associated PackageVer instances.

        # - The UUID of the Package instance is provided in the URL of the HTTP
        #   request. This instance is updated based on the data provided in the request.
        # - If the package name changes, the UUID of the Package instance changes.
        # - If the package name in the request collides with another already-existing
        #   Package object, the request-supplied UUID is deleted and the returned UUID
        #   is the UUID of the Package object with the request-supplied package name.
        # - Versions are replaced by the versions provided in the request.
        """

        # NOTE: This method needs to have _unembargo_if_requested() from
        #       FlawPackageVersionACLMixinSerializer.update() already executed at this point.
        #       This is ensured by the MRO of
        #       FlawPackageVersionSerializer.update().

        versions = validated_data.pop("versions")
        package = validated_data.pop("package")
        flaw = validated_data.pop("flaw")

        # NOTE: "package_instance" contains request-provided "updated_dt",
        #       but "retrieved_package_instance" contains database-stored
        #       "updated_dt".
        # NOTE: We must continue with "package_instance" so that TrackingMixin
        #       validates the "updated_dt" timestamp correctly.
        # NOTE: "retrieved_package_instance" was found based on UUID, whereas
        #       "package_instance" is searched based on (flaw, package).
        package_instance = Package.objects.create_package(
            flaw=flaw,
            package=package,
            **validated_data,
        )
        if package_instance.uuid != retrieved_package_instance.uuid:
            # The package name got changed in the request.
            # Delete retrieved_package_instance.
            # Package_instance is either new, or it is an existing Package
            # instance if the name got changed to an already-existing one.
            retrieved_package_instance.versions.all().delete()
            retrieved_package_instance.delete()

        # remove all the existing versions
        package_instance.versions.all().delete()
        # replace them
        for version in versions:
            version = version["version"]
            PackageVer.objects.get_or_create(
                version=version,
                package=package_instance,
            )

        # NOTE: Bugzilla sync needs to have the equivalent of these 2 lines from
        #       BugzillaBareSyncMixinSerializer.update() executed before the return:
        #           bzkey = self._BugzillaBareSyncMixinSerializer__get_bz_api_key()
        #           package_instance.save(bz_api_key=bzkey)
        #       This is ensured by the MRO of
        #       FlawPackageVersionSerializer.update() and the following line:
        try:
            package_instance = super().update(package_instance)
        # TODO remove explicit 400 in favor of implicit 409
        # however it is not completely straight forward here
        # as it seems to break atomicity which is not acceptable
        except DataInconsistencyException as e:
            # translate internal exception into Django serializable
            raise BadRequest(
                "Received model contains non-refreshed and outdated data! "
                "It has been probably edited by someone else in the meantime"
            ) from e

        return package_instance


# TODO I split the ACLMixinSerializer into two for now
# as the PackageVersion specifics are not compatible with
# the fixed way the serializers should work (calling save
# just once using proper arguments and not multiple times)
# and the specifics are too complicated and fitting them
# into the same right base class would make it ugly
class FlawPackageVersionACLMixinSerializer(serializers.ModelSerializer):
    """
    ACLMixin class serializer
    translates embargoed boolean to ACLs
    """

    embargoed = serializers.BooleanField(
        help_text=(
            "The embargoed boolean attribute is technically read-only as it just indirectly "
            "modifies the ACLs but is mandatory as it controls the access to the resource."
        ),
    )
    visibility = serializers.ChoiceField(
        choices=ACLMixinVisibility,
        read_only=True,
        help_text="The visibility level of the resource based on ACL read groups.",
    )

    class Meta:
        abstract = True
        fields = ["embargoed", "visibility"]
        model = ACLMixin

    def validate_embargoed(self, embargoed: bool):
        acl = ACL.EMBARGO if embargoed else ACL.PUBLIC
        user_groups = [
            group.name for group in self.context["request"].user.groups.all()
        ]

        can_read = any(group in acl.read for group in user_groups)
        can_write = any(group in acl.write for group in user_groups)

        if not can_read:
            raise serializers.ValidationError(
                f"Cannot provide access without being a member of at least one of the following LDAP group(s): {','.join(acl.read)}"
            )
        if not can_write:
            raise serializers.ValidationError(
                f"Cannot provide access without being a member of at least one of the following LDAP group(s): {','.join(acl.write)}"
            )
        return embargoed

    def create(self, validated_data):
        self._parse_embargo_request_to_acls(validated_data, validated_data["embargoed"])
        return super().create(validated_data)

    def update(self, instance, validated_data):
        self._unembargo_if_requested(validated_data, instance)
        return super().update(instance, validated_data)

    def _parse_embargo_request_to_acls(
        self, validated_data: dict, embargoed: bool
    ) -> None:
        acl = ACL.EMBARGO if embargoed else ACL.PUBLIC
        validated_data["acl_read"] = acl.uuid_read
        validated_data["acl_write"] = acl.uuid_write

    def _unembargo_if_requested(self, validated_data: dict, instance) -> None:
        validated_data["acl_read"] = instance.acl_read
        validated_data["acl_write"] = instance.acl_write
        if validated_data.get("embargoed") is False and instance.is_embargoed:
            self._parse_embargo_request_to_acls(validated_data, False)


class FlawPackageVersionSerializer(
    FlawPackageVersionACLMixinSerializer,
    FlawPackageVersionSerializerMixin,
    BugzillaBareSyncMixinSerializer,
    IncludeExcludeFieldsMixin,
    TrackingMixinSerializer,
):
    """Package model serializer"""

    versions = FlawVersionSerializer(many=True)

    class Meta:
        model = Package
        fields = (
            ["package", "versions", "flaw", "uuid"]
            + ACLMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
        )


@extend_schema_serializer(exclude_fields=["flaw"])
class FlawPackageVersionPutSerializer(FlawPackageVersionSerializer):
    # Extra serializer for PUT request because flaw shouldn't be
    # required in the body (already included in the path).
    pass


@extend_schema_serializer(exclude_fields=["flaw", "updated_dt"])
class FlawPackageVersionPostSerializer(FlawPackageVersionSerializer):
    # Extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise.
    # Flaw shouldn't be required in the body (already included in the path).
    pass


class FlawReferenceSerializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    IncludeExcludeFieldsMixin,
    JiraAPIKeyMixin,
    TrackingMixinSerializer,
):
    """FlawReference serializer"""

    class Meta:
        """filter fields"""

        model = FlawReference
        fields = (
            ["description", "flaw", "type", "url", "uuid"]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
        )

    def create(self, validated_data):
        """Handles reference creation and sync with Jira trackers if needed."""
        new_ref = super().create(validated_data)
        self.update_trackers(None, new_ref)
        return new_ref

    def update(self, instance, validated_data):
        """Handles reference update and sync with Jira trackers if needed."""
        old_ref = FlawReference.objects.get(uuid=instance.uuid)
        new_ref = super().update(instance, validated_data)
        self.update_trackers(old_ref, new_ref)
        return new_ref

    def update_trackers(self, old_ref, new_ref):
        """
        Updates the related Jira trackers passing the references as links if needed.
        """
        if old_ref is not None and not differ(old_ref, new_ref, ["url", "description"]):
            return

        new_ref.sync_to_trackers(
            jira_token=self.get_jira_token(), jira_email=self.get_jira_email()
        )


@extend_schema_serializer(exclude_fields=["updated_dt", "flaw"])
class FlawReferencePostSerializer(FlawReferenceSerializer):
    # extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise
    pass


@extend_schema_serializer(exclude_fields=["flaw"])
class FlawReferencePutSerializer(FlawReferenceSerializer):
    # Extra serializer for PUT request because flaw shouldn't be
    # required in the body (already included in the path).
    pass


class UpstreamDataSerializer(
    ACLMixinSerializer,
    AlertMixinSerializer,
    IncludeExcludeFieldsMixin,
    TrackingMixinSerializer,
):
    """Serializer for OSV/collector upstream metadata attached to a flaw (read-only via API)."""

    upstream_purls = serializers.JSONField(read_only=True)
    source = serializers.ChoiceField(choices=UpstreamData.Source, read_only=True)

    class Meta:
        model = UpstreamData
        fields = (
            [
                "uuid",
                "flaw",
                "upstream_purls",
                "source",
            ]
            + ACLMixinSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
        )


class FlawCVSSSerializer(
    AbstractCVSSSerializer,
    JiraAPIKeyMixin,
):
    """FlawCVSS serializer"""

    cvss_version = serializers.ChoiceField(
        choices=FlawCVSS.CVSSVersion, source="version"
    )

    class Meta:
        """filter fields"""

        model = FlawCVSS
        fields = ["flaw"] + AbstractCVSSSerializer.Meta.fields

    def update(self, instance, validated_data):
        """Handles CVSS update and sync with Jira trackers if needed."""
        old_cvss = FlawCVSS.objects.get(uuid=instance.uuid)
        new_cvss = super().update(instance, validated_data)
        self.update_trackers(old_cvss, new_cvss)
        return new_cvss

    def update_trackers(self, old_cvss, new_cvss):
        """
        Updates the related Jira trackers if needed.
        """
        if old_cvss is not None and not differ(
            old_cvss, new_cvss, ["score", "vector", "issuer"]
        ):
            return

        new_cvss.sync_to_trackers(
            jira_token=self.get_jira_token(), jira_email=self.get_jira_email()
        )


@extend_schema_serializer(exclude_fields=["updated_dt", "flaw"])
class FlawCVSSPostSerializer(FlawCVSSSerializer):
    # Extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise.
    # Flaw shouldn't be required in the body (already included in the path).
    pass


@extend_schema_serializer(exclude_fields=["flaw"])
class FlawCVSSPutSerializer(FlawCVSSSerializer):
    # Extra serializer for PUT request because flaw shouldn't be
    # required in the body (already included in the path).
    pass


class FlawCVSSV2Serializer(AbstractCVSSSerializer):
    issuer = serializers.ChoiceField(choices=CVSS.CVSSIssuer, read_only=True)

    def create(self, validated_data: dict) -> FlawCVSS:
        validated_data["issuer"] = FlawCVSS.CVSSIssuer.REDHAT
        return super().create(validated_data)

    class Meta:
        model = FlawCVSS
        fields = ["flaw"] + AbstractCVSSSerializer.Meta.fields


@extend_schema_serializer(exclude_fields=["flaw", "updated_dt"])
class FlawCVSSV2PostSerializer(FlawCVSSV2Serializer): ...


@extend_schema_serializer(exclude_fields=["flaw"])
class FlawCVSSV2PutSerializer(FlawCVSSV2Serializer): ...


class LabelDefinitionSerializer(serializers.Serializer):
    """Serializer for label definition registry entries."""

    name = serializers.CharField(max_length=255)
    type = serializers.CharField(read_only=True)


def _copy_parent_flaw_acls(validated_data):
    """
    Copy acl_read/acl_write from the parent Flaw into validated_data when
    creating a label. Labels do not expose embargoed in the API.
    """
    if "acl_read" in validated_data and "acl_write" in validated_data:
        return validated_data

    flaw_id = validated_data.get("flaw_id")
    if flaw_id is None:
        return validated_data

    flaw = Flaw.objects.get(uuid=flaw_id)
    validated_data["acl_read"] = list(flaw.acl_read)
    validated_data["acl_write"] = list(flaw.acl_write)
    return validated_data


class FlawCollaboratorSerializer(TrackingMixinSerializer):
    """FlawCollaborator serializer"""

    flaw = serializers.UUIDField(write_only=True, source="flaw_id")
    label = serializers.CharField(source="name", max_length=255)
    type = serializers.ChoiceField(
        choices=FlawLabel.LabelType.choices,
        default=FlawLabel.LabelType.CONTEXT_BASED,
    )
    state = serializers.ChoiceField(
        choices=CollaboratorLabel.State.choices,
        required=False,
    )
    contributor = serializers.CharField(
        required=False, allow_blank=True, max_length=255
    )
    relevant = serializers.BooleanField(required=False)

    class Meta:
        model = FlawLabel
        fields = ["uuid", "flaw", "label", "state", "contributor", "relevant", "type"]
        validators = []

    def _get_model_field_names(self, model_class):
        return {f.name for f in model_class._meta.get_fields()}

    def _strip_unsupported_fields(self, model_class, data):
        model_fields = self._get_model_field_names(model_class)
        for field in ("state", "contributor", "relevant"):
            if field not in model_fields:
                data.pop(field, None)

    def to_representation(self, instance):
        return {
            "uuid": str(instance.uuid),
            "label": instance.name,
            "type": instance.type,
            "state": getattr(instance, "state", "NEW"),
            "contributor": getattr(instance, "contributor", ""),
            "relevant": getattr(instance, "relevant", True),
        }

    def validate(self, attrs):
        """Validate that the label doesn't already exist for this flaw"""
        if self.instance is None:  # Only check on create, not update
            flaw_id = attrs.get("flaw_id")
            name = attrs.get("name")

            if flaw_id and name:
                # Check against base FlawLabel model to catch duplicates across all label types
                # The unique constraint is on (flaw, name) regardless of type
                if FlawLabel.objects.filter(flaw_id=flaw_id, name=name).exists():
                    raise serializers.ValidationError(
                        {"label": [f"Label '{name}' already exists."]}
                    )
        return attrs

    def create(self, validated_data):
        label_type = validated_data.pop("type", FlawLabel.LabelType.CONTEXT_BASED)

        if label_type == FlawLabel.LabelType.PRODUCT_FAMILY:
            raise serializers.ValidationError(
                {
                    "label": (
                        "Only context-based and alias labels can be manually"
                        f" added to flaws. '{validated_data.get('name')}'"
                        " is a product-based label."
                    )
                }
            )
        if label_type == FlawLabel.LabelType.BU:
            raise serializers.ValidationError(
                {"label": "BU labels cannot be created through the API."}
            )

        model_class = FlawLabel.TYPE_TO_MODEL.get(label_type)
        if model_class is None:
            raise serializers.ValidationError(
                {"type": f"Unknown label type '{label_type}'."}
            )

        self._strip_unsupported_fields(model_class, validated_data)
        _copy_parent_flaw_acls(validated_data)

        try:
            return model_class.objects.create(**validated_data)
        except ValidationError as e:
            if hasattr(e, "message_dict"):
                # Map "name" field errors to "label" for API consistency
                if "name" in e.message_dict:
                    raise serializers.ValidationError({"label": e.message_dict["name"]})
                raise serializers.ValidationError(e.message_dict)
            raise serializers.ValidationError(e.messages)

    def update(self, instance, validated_data):
        if validated_data.get("name") != instance.name:
            raise serializers.ValidationError(
                {"label": "Label name cannot be changed."}
            )
        validated_data.pop("type", None)

        if instance.type == FlawLabel.LabelType.BU:
            for key, value in validated_data.items():
                if key == "contributor":
                    continue
                if value != getattr(instance, key):
                    raise serializers.ValidationError(
                        {"label": "Only the contributor of a BU label can be changed."}
                    )

        self._strip_unsupported_fields(type(instance), validated_data)

        contributor_changed = (
            instance.type == FlawLabel.LabelType.BU
            and "contributor" in validated_data
            and validated_data["contributor"] != instance.contributor
        )
        instance = super().update(instance, validated_data)
        if contributor_changed:
            instance.flaw.tasksync_bu_label_owners()

        return instance


@extend_schema_serializer(exclude_fields=["flaw", "relevant"])
class FlawCollaboratorPostSerializer(FlawCollaboratorSerializer):
    type = serializers.ChoiceField(
        choices=[
            c
            for c in FlawLabel.LabelType.choices
            if c[0] != FlawLabel.LabelType.PRODUCT_FAMILY
        ],
        default=FlawLabel.LabelType.CONTEXT_BASED,
    )


class FlawLabelSerializer(TrackingMixinSerializer):
    """
    Flaw label serializer with type-specific fields
    """

    _OPTIONAL_FIELDS = ("state", "contributor", "relevant", "reason")

    flaw = serializers.UUIDField(write_only=True, source="flaw_id")
    name = serializers.CharField(max_length=255)
    type = serializers.ChoiceField(
        choices=FlawLabel.LabelType.choices,
        required=False,
    )
    state = serializers.ChoiceField(
        choices=CollaboratorLabel.State.choices,
        required=False,
    )
    contributor = serializers.CharField(
        required=False, allow_blank=True, max_length=255
    )
    relevant = serializers.BooleanField(required=False)
    reason = serializers.CharField(required=False, allow_blank=True)

    class Meta:
        model = FlawLabel
        fields = [
            "uuid",
            "flaw",
            "name",
            "type",
            "state",
            "contributor",
            "relevant",
            "reason",
        ]
        validators = []

    def _get_model_field_names(self, model_class):
        return {f.name for f in model_class._meta.get_fields()}

    def _strip_unsupported_fields(self, model_class, data):
        model_fields = self._get_model_field_names(model_class)
        for field in self._OPTIONAL_FIELDS:
            if field not in model_fields:
                data.pop(field, None)

    def to_representation(self, instance):
        data = {
            "uuid": str(instance.uuid),
            "name": instance.name,
            "type": instance.type,
        }
        for field in self._OPTIONAL_FIELDS:
            if hasattr(type(instance), field) or field in self._get_model_field_names(
                type(instance)
            ):
                data[field] = getattr(instance, field)
        return data

    def validate(self, attrs):
        """Validate that the label doesn't already exist for this flaw"""
        if self.instance is None:  # Only check on create, not update
            flaw_id = attrs.get("flaw_id")
            name = attrs.get("name")

            if flaw_id and name:
                # Check against base FlawLabel model to catch duplicates across all label types
                # The unique constraint is on (flaw, name) regardless of type
                if FlawLabel.objects.filter(flaw_id=flaw_id, name=name).exists():
                    raise serializers.ValidationError(
                        {"name": [f"Label '{name}' already exists."]}
                    )
        return attrs

    def create(self, validated_data):
        label_type = validated_data.pop("type", None)

        if label_type is None:
            raise serializers.ValidationError(
                {"type": "This field is required for creating labels."}
            )

        if label_type == FlawLabel.LabelType.PRODUCT_FAMILY:
            raise serializers.ValidationError(
                {
                    "name": (
                        "Only context-based and alias labels can be manually"
                        f" added to flaws. '{validated_data.get('name')}'"
                        " is a product-based label."
                    )
                }
            )

        if label_type == FlawLabel.LabelType.BU:
            raise serializers.ValidationError(
                {"name": "BU labels cannot be created through the API."}
            )

        model_class = FlawLabel.TYPE_TO_MODEL.get(label_type)
        if model_class is None:
            raise serializers.ValidationError(
                {"type": f"Unknown label type '{label_type}'."}
            )

        self._strip_unsupported_fields(model_class, validated_data)
        _copy_parent_flaw_acls(validated_data)

        try:
            return model_class.objects.create(**validated_data)
        except ValidationError as e:
            if hasattr(e, "message_dict"):
                raise serializers.ValidationError(e.message_dict)
            raise serializers.ValidationError(e.messages)

    def update(self, instance, validated_data):
        if validated_data.get("name") != instance.name:
            raise serializers.ValidationError({"name": "Label name cannot be changed."})

        self._strip_unsupported_fields(type(instance), validated_data)

        if instance.type == FlawLabel.LabelType.BU:
            for key, value in validated_data.items():
                if key == "contributor":
                    continue
                if value != getattr(instance, key):
                    raise serializers.ValidationError(
                        {"name": "Only the contributor of a BU label can be changed."}
                    )
        validated_data.pop("type", None)

        contributor_changed = (
            instance.type == FlawLabel.LabelType.BU
            and "contributor" in validated_data
            and validated_data["contributor"] != instance.contributor
        )
        instance = super().update(instance, validated_data)
        if contributor_changed:
            instance.flaw.tasksync_bu_label_owners()

        return instance


@extend_schema_serializer(exclude_fields=["flaw", "relevant"])
class FlawLabelPostSerializer(FlawLabelSerializer):
    type = serializers.ChoiceField(
        choices=[
            c
            for c in FlawLabel.LabelType.choices
            if c[0] != FlawLabel.LabelType.PRODUCT_FAMILY
        ],
    )


@extend_schema_serializer(exclude_fields=["flaw"])
class FlawLabelPutSerializer(FlawLabelSerializer):
    type = serializers.ChoiceField(
        choices=[
            c
            for c in FlawLabel.LabelType.choices
            if c[0] != FlawLabel.LabelType.PRODUCT_FAMILY
        ],
        required=False,
    )


@extend_schema_serializer(
    deprecate_fields=["group_key", "team_id", "requires_cve_description"]
)
class FlawSerializer(
    ACLMixinSerializer,
    BugzillaSyncMixinSerializer,
    JiraTaskSyncMixinSerializer,
    TrackingMixinSerializer,
    WorkflowModelSerializer,
    IncludeExcludeFieldsMixin,
    IncludeMetaAttrMixin,
    AlertMixinSerializer,
    HistoryMixinSerializer,
):
    """serialize flaw model"""

    embargoed = serializers.BooleanField(
        help_text=(
            "The embargoed boolean attribute is technically read-only as it just indirectly "
            "modifies the ACLs but is mandatory as it controls the access to the resource."
        ),
    )

    history_relations = (
        HistoryRelation(
            field_name="affects",
            serializer_class=AffectSerializer,
            accessor=lambda flaw: flaw.affects.all(),
        ),
    )

    # All currently used keys in Flaw.meta_attr used for SwaggerUI population,
    # whenever we introduce new key, which users might be interested in, we should
    # add it to this tuple.
    #
    # See osidb/helpers.py::get_unique_meta_attr_keys for listing all existing keys
    # in the DB
    META_ATTR_KEYS = (
        "acknowledgments",
        "acks_not_needed",
        "affects",
        "alias",
        "bz_datascore",
        "bz_id",
        "checklists",
        "classification",
        "cwe",
        "depends_on",
        "impact",
        "jira_trackers",
        "mitigate",
        "mitigation",
        "public",
        "references",
        "related_cves",
        "reported",
        "source",
        "statement",
        "task_owner",
        "labels",
    )

    cve_id = serializers.CharField(required=False, allow_null=True, allow_blank=True)
    trackers = FlawAffectsTrackersField(source="*", read_only=True)
    affects = serializers.SerializerMethodField()
    comments = CommentSerializer(many=True, read_only=True)
    acknowledgments = FlawAcknowledgmentSerializer(many=True, read_only=True)
    references = FlawReferenceSerializer(many=True, read_only=True)
    cvss_scores = FlawCVSSSerializer(many=True, read_only=True)
    package_versions = PackageSerializer(many=True, read_only=True)
    upstream_data = UpstreamDataSerializer(many=True, read_only=True)

    requires_cve_description = serializers.SerializerMethodField()
    selected_cve_description = serializers.ReadOnlyField()

    labels = FlawLabelSerializer(many=True, required=False, read_only=True)

    meta_attr = serializers.SerializerMethodField()

    @extend_schema_field(
        {
            "type": "object",
            "properties": {
                **{key: {"type": "string"} for key in META_ATTR_KEYS if key != "bz_id"},
                "bz_id": {
                    "type": "string",
                    "deprecated": True,
                    "description": "Deprecated response alias for the top-level bz_id field.",
                },
            },
        }
    )
    def get_meta_attr(self, obj):
        meta_attr = dict(super().get_meta_attr(obj))
        if obj.bz_id is not None and (
            "bz_id" in self._include_meta_attr or "*" in self._include_meta_attr
        ):
            # Preserve the legacy response without modifying the stored metadata.
            meta_attr["bz_id"] = str(obj.bz_id)
        return meta_attr

    def get_requires_cve_description(self, obj):
        return obj.FlawRequiresCVEDescription.NOVALUE

    @extend_schema_field(AffectSerializer(many=True))
    def get_affects(self, obj):
        """affects serializer getter"""
        affects = obj.affects.all()

        context = {
            "include_fields": self._next_level_include_fields.get("affects", []),
            "exclude_fields": self._next_level_exclude_fields.get("affects", []),
            "include_meta_attr": self._next_level_include_meta_attr.get("affects", []),
        }
        context["visible_tracker_cve_ids"] = self.context.setdefault(
            "visible_tracker_cve_ids", {}
        )
        if "history_cache" in self.context:
            context["history_cache"] = self.context["history_cache"]

        request = self.context.get("request")
        if request:
            # Filter only affects with trackers corresponding to specified IDs
            tracker_ids = request.query_params.get("tracker_ids")
            if tracker_ids:
                affects = affects.filter(
                    tracker__external_system_id__in=tracker_ids.split(",")
                )

            # If we have requested history on Flaw, then apply it to affects as well
            include_history = request.query_params.get("include_history")
            if include_history:
                context["include_history"] = include_history

        serializer = AffectSerializer(
            instance=affects, many=True, read_only=True, context=context
        )
        return serializer.data

    class Meta:
        """filter fields"""

        model = Flaw
        list_serializer_class = FlawListSerializer
        fields = (
            [
                "uuid",
                "cve_id",
                "bz_id",
                "impact",
                "components",
                "title",
                "trackers",
                "comment_zero",
                "cve_description",
                "selected_cve_description",
                "requires_cve_description",
                "statement",
                "cwe_id",
                "unembargo_dt",
                "source",
                "reported_dt",
                "mitigation",
                "major_incident_state",
                "major_incident_start_dt",
                "nist_cvss_validation",
                "upstream_data",
                "affects",
                "comments",
                "meta_attr",
                "aegis_meta",
                "assist_meta",
                "package_versions",
                "acknowledgments",
                "references",
                "cvss_scores",
                "labels",
            ]
            + ACLMixinSerializer.Meta.fields
            + TrackingMixinSerializer.Meta.fields
            + WorkflowModelSerializer.Meta.fields
            + AlertMixinSerializer.Meta.fields
            + HistoryMixinSerializer.Meta.fields
        )
        read_only_fields = ["assist_meta", "bz_id"]

    def validate_embargoed(self, embargoed: bool):
        if embargoed:
            acl = ACL.EMBARGO
        elif self.instance is None:
            acl = ACL.INTERNAL
        else:
            acl = ACL.PUBLIC

        user_groups = [
            group.name for group in self.context["request"].user.groups.all()
        ]

        can_read = any(group in acl.read for group in user_groups)
        can_write = any(group in acl.write for group in user_groups)

        if not can_read:
            raise serializers.ValidationError(
                f"Cannot provide access without being a member of at least one of the following LDAP group(s): {','.join(acl.read)}"
            )
        if not can_write:
            raise serializers.ValidationError(
                f"Cannot provide access without being a member of at least one of the following LDAP group(s): {','.join(acl.write)}"
            )
        return embargoed

    def _is_public(self, flaw, validated_data):
        """
        check whether the flaw is public
        based on the preliminary raw ACLs
        """
        embargoed = validated_data.get("embargoed", flaw.is_embargoed)
        acl_read = ACL.EMBARGO.uuid_read if embargoed else ACL.PUBLIC.uuid_read
        return all(group in flaw.acls_public for group in acl_read)

    def create(self, validated_data):
        """
        perform the flaw instance creation
        with any necessary extra actions
        """
        acl = ACL.EMBARGO if validated_data["embargoed"] else ACL.INTERNAL

        validated_data["acl_read"] = acl.uuid_read
        validated_data["acl_write"] = acl.uuid_write

        return super().create(validated_data)

    def update(self, new_flaw, validated_data, *args, **kwargs):
        """
        perform the flaw instance update
        with any necessary extra actions
        """
        #########################
        # 1) pre-update actions #
        #########################

        # store the old flaw for the later comparison
        old_flaw = Flaw.objects.get(uuid=new_flaw.uuid)

        #####################
        # 2) update actions #
        #####################

        # unembargo
        #
        # the only possible change of the embargo visibility is
        # the unembargo as the validations prevent the opposite
        #
        # we have to check whether the new flaw is public
        # based on the raw ACLs as it was not yet updated
        if old_flaw.is_embargoed and self._is_public(new_flaw, validated_data):
            new_flaw.unembargo()
            new_flaw._acls_already_propagated = True

        # Force Jira task creation if requested
        request = self.context.get("request")
        if request:
            if request.query_params.get("create_jira_task"):
                kwargs["force_creation"] = True

        # perform regular flaw update
        new_flaw = super().update(new_flaw, validated_data, *args, **kwargs)

        ##########################
        # 3) post-update actions #
        ##########################

        # update trackers if needed
        self.update_trackers(old_flaw, new_flaw)

        #####################
        # 4) return updated #
        #####################

        return new_flaw

    def update_trackers(self, old_flaw, new_flaw):
        """
        update the related trackers if needed
        """

        def mi_differ(flaw1, flaw2):
            """
            boolean check whether the given flaws
            differ in MI value in an important way
            """
            if not differ(flaw1, flaw2, ["major_incident_state"]):
                return False

            # we only care for a change from or to some of the approved states
            return bool(
                {flaw1.major_incident_state, flaw2.major_incident_state}.intersection(
                    [
                        Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
                        Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
                        # Flaw.FlawMajorIncident.MINOR_INCIDENT_APPROVED is not
                        # included as it has no engineering impact
                    ]
                )
            )

        # we only need to sync the trackers when crucial attributes change
        # plus in the case of the MI we care for specific changes only
        #
        # the crucial attributes are those influencing the SLO deadline plus the CVE ID
        #
        # in the case of impact we should ideally check whether the change actually
        # changes the tracker aggregated impact (in cases of multi-flaw trackers)
        # but that drastically increases the code complexity and brings only a little
        # value - would prevent a rare extra update attempt without any real effect
        if (
            not differ(
                old_flaw,
                new_flaw,
                ["components", "cve_id", "is_embargoed", "unembargo_dt"],
            )
            and not mi_differ(old_flaw, new_flaw)
            and Impact(old_flaw.impact) == Impact(new_flaw.impact)
        ):
            return

        for affect in new_flaw.affects.all():
            # no tracker updates for community affects
            # because it was requested not to spam them
            if affect.is_community:
                continue

            tracker = affect.tracker
            if tracker is None:
                continue

            # no tracker updates for the closed ones
            # unless unembargoing a closed tracker
            is_unembargoing = old_flaw.is_embargoed and not new_flaw.is_embargoed
            if tracker.is_closed and not is_unembargoing:
                continue

            if (
                tracker.meta_attr.get("jira_issuetype") != "Vulnerability"
                or tracker.type != Tracker.TrackerType.JIRA
            ) and (
                not differ(
                    old_flaw, new_flaw, ["cve_id", "is_embargoed", "unembargo_dt"]
                )
                and not mi_differ(old_flaw, new_flaw)
                and Impact(old_flaw.impact) == Impact(new_flaw.impact)
            ):
                # If the non-components attributes are unchanged, a tracker update is
                # necessary only for Vulnerability issuetype Jira trackers because only
                # those contain components. And this tracker is not Vuln. issuetype.
                continue

            # perform the tracker update
            # could be done async eventually
            tracker.save(
                # the serializer does not care for the backend system
                # therefore at this point we simply require both secrets
                bz_api_key=self.get_bz_api_key(),
                jira_token=self.get_jira_token(),
                jira_email=self.get_jira_email(),
                # do not raise validation errors here as the tracker is not what
                # the user touches which would make the errors hard to understand
                raise_validation_error=False,
            )


@extend_schema_serializer(
    exclude_fields=["updated_dt"],
    deprecate_fields=[
        "major_incident_state",
        "group_key",
        "team_id",
        "requires_cve_description",
    ],
)
class FlawPostSerializer(FlawSerializer):
    # extra serializer for POST request as there is no last update
    # timestamp but we need to make the field mandatory otherwise
    pass


@extend_schema_serializer(
    deprecate_fields=[
        "major_incident_state",
        "group_key",
        "team_id",
        "requires_cve_description",
    ],
)
class FlawPutSerializer(FlawSerializer):
    pass


# fields exposed on the v2 flaw API only; excluded from the v1 serializer below
V2_ONLY_FLAW_FIELDS = ("resolved_dt",)


class FlawV1Serializer(FlawSerializer):
    """Serializer for the flaw model adapted to affects v1"""

    labels = FlawCollaboratorSerializer(many=True, required=False, read_only=True)

    # fields exposed on the v2 flaw API only; exclude them from v1
    resolved_dt = None

    class Meta(FlawSerializer.Meta):
        fields = [f for f in FlawSerializer.Meta.fields if f not in V2_ONLY_FLAW_FIELDS]

    history_relations = (
        HistoryRelation(
            field_name="affects",
            serializer_class=AffectV1Serializer,
            accessor=lambda flaw: AffectV1.objects.filter(flaw=flaw),
        ),
    )

    @extend_schema_field(AffectV1Serializer(many=True))
    def get_affects(self, obj):
        # Query the AffectV1 read-only model instead of the original Affect model.
        affects_v1 = AffectV1.objects.filter(flaw=obj)

        context = {
            "include_fields": self._next_level_include_fields.get("affects", []),
            "exclude_fields": self._next_level_exclude_fields.get("affects", []),
            "include_meta_attr": self._next_level_include_meta_attr.get("affects", []),
        }
        if "history_cache" in self.context:
            context["history_cache"] = self.context["history_cache"]

        request = self.context.get("request")
        if request:
            # Filter only affects with trackers corresponding to specified IDs
            tracker_ids_param = request.query_params.get("tracker_ids")
            if tracker_ids_param:
                tracker_uuids = Tracker.objects.filter(
                    external_system_id__in=tracker_ids_param.split(",")
                ).values_list("uuid", flat=True)
                affects_v1 = affects_v1.filter(
                    uuid__in=Affect.objects.filter(tracker__uuid__in=tracker_uuids)
                    .values_list("uuid", flat=True)
                    .distinct()
                )

            # If we have requested history on Flaw, then apply it to affects as well
            if request.query_params.get("include_history"):
                context["include_history"] = request.query_params.get("include_history")

        # Materialize affect list so we don't re-run the query
        affects = list(affects_v1)

        # Bulk prefetch alerts for all affects to avoid N+1 queries
        if affects:
            affect_uuid_set = {str(a.uuid) for a in affects}
            # Alerts are linked to Affect model (not AffectV1), so use Affect ContentType
            affect_content_type = ContentType.objects.get_for_model(Affect)
            # Compute a global lower bound for created_dt to limit DB scan
            min_last_validated = min(
                (getattr(a, "last_validated_dt", None) or timezone.now())
                for a in affects
            )
            alerts_qs = (
                Alert.objects.filter(
                    content_type=affect_content_type,
                    object_id__in=affect_uuid_set,
                    created_dt__gte=min_last_validated,
                )
                .select_related("content_type")
                .only(
                    "uuid",
                    "name",
                    "description",
                    "alert_type",
                    "resolution_steps",
                    "content_type",
                    "object_id",
                    "created_dt",
                    "acl_read",
                    "acl_write",
                )
            )
            alerts_by_object_id = defaultdict(list)
            for alert in alerts_qs:
                alerts_by_object_id[alert.object_id].append(alert)
            # Attach prefetched alerts to each affect instance, filtered by last_validated_dt
            for a in affects:
                instance_last_validated = (
                    getattr(a, "last_validated_dt", None) or timezone.now()
                )
                all_alerts = alerts_by_object_id.get(str(a.uuid), [])
                a.alerts = [
                    alert
                    for alert in all_alerts
                    if alert.created_dt >= instance_last_validated
                ]

        tracker_uuid_set = set()
        affects_by_tracker = defaultdict(list)
        tracker_uuids_by_affect = defaultdict(list)

        if affects:
            for affect_uuid, tracker_uuid in (
                Affect.objects.filter(uuid__in=affect_uuid_set)
                .exclude(tracker__isnull=True)
                .values_list("uuid", "tracker__uuid")
                .distinct()
            ):
                tracker_uuid_set.add(tracker_uuid)
                affects_by_tracker[tracker_uuid].append(affect_uuid)
                tracker_uuids_by_affect[str(affect_uuid)].append(str(tracker_uuid))

        # Fetch and serialize each tracker
        tracker_list = {}
        if tracker_uuid_set:
            tracker_qs = Tracker.objects.filter(uuid__in=tracker_uuid_set)

            # Send a pre-fetched affect list to TrackerV1Serializer
            tracker_context = {
                "include_fields": self._next_level_include_fields.get(
                    "affects.trackers", []
                ),
                "exclude_fields": self._next_level_exclude_fields.get(
                    "affects.trackers", []
                ),
                "include_meta_attr": self._next_level_include_meta_attr.get(
                    "affects.trackers", []
                ),
                "affects_by_tracker": affects_by_tracker,
                "visible_tracker_cve_ids": self.context.setdefault(
                    "visible_tracker_cve_ids", {}
                ),
            }
            serialized = TrackerV1Serializer(
                tracker_qs, many=True, read_only=True, context=tracker_context
            ).data
            for t in serialized:
                tracker_list[t["uuid"]] = t

        cvss_id_set = set()
        for a in affects:
            ids = getattr(a, "all_cvss_score_ids", None) or []
            cvss_id_set.update(ids)

        cvss_list = {}
        if cvss_id_set:
            cvss_qs = AffectCVSS.objects.filter(uuid__in=cvss_id_set)
            for item in AffectCVSSSerializer(cvss_qs, many=True).data:
                cvss_list[item["uuid"]] = item

        # Pass down caches
        context["tracker_list_by_uuid"] = tracker_list
        context["tracker_uuids_by_affect"] = tracker_uuids_by_affect
        context["cvss_list_by_uuid"] = cvss_list

        return AffectV1Serializer(
            affects, many=True, read_only=True, context=context
        ).data


class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = [
            "bz_user_id",
            "jira_user_id",
        ]


class UserSerializer(serializers.ModelSerializer):
    groups = serializers.StringRelatedField(many=True)
    profile = ProfileSerializer(read_only=True)

    class Meta:
        model = User
        fields = [
            "username",
            "email",
            "groups",
            "profile",
        ]


class FlawCommentSerializer(
    CommentSerializer,
    ACLMixinSerializer,
    BugzillaSyncMixinSerializer,
    IncludeExcludeFieldsMixin,
):
    """FlawComment serializer for use by flaw_comments endpoint"""

    def create(self, validated_data):
        """
        Create FlawComment instance by deserializing input.
        """
        return super().create(validated_data)

    class Meta:
        """filter fields"""

        model = FlawComment
        fields = (
            [
                "flaw",
                "text",
            ]
            + CommentSerializer.Meta.fields
            + ACLMixinSerializer.Meta.fields
        )
        read_only_fields = [
            "external_system_id",
        ]


@extend_schema_serializer(exclude_fields=["external_system_id", "flaw", "updated_dt"])
class FlawCommentPostSerializer(FlawCommentSerializer):
    # Extra serializer for POST request because some fields are not
    # submittable by the client and their submit values are hardwired
    # in create().
    # This class is just for schema generation, not for actual execution.
    pass


class IntegrationTokenGetSerializer(serializers.Serializer):
    jira = serializers.CharField(allow_null=True)
    bugzilla = serializers.CharField(allow_null=True)


class IntegrationTokenPatchSerializer(serializers.Serializer):
    jira = serializers.CharField(required=False, write_only=True)
    bugzilla = serializers.CharField(required=False, write_only=True)

    def validate(self, attrs: dict) -> dict:
        if "jira" not in attrs and "bugzilla" not in attrs:
            raise serializers.ValidationError(
                "At least one third-party integration token must be provided"
            )
        return attrs


class IncidentRequestSerializer(serializers.Serializer):
    comment = serializers.CharField(write_only=True)
    kind = serializers.ChoiceField(choices=Flaw.FlawMajorIncident.request_states())


# AI-Generated: GPT-5.2
class SyncManagerSerializer(serializers.ModelSerializer):
    class Meta:
        model = SyncManager
        fields = [
            "id",
            "name",
            "sync_id",
            "last_scheduled_dt",
            "last_started_dt",
            "last_finished_dt",
            "last_failed_dt",
            "last_consecutive_failures",
            "permanently_failed",
            "last_rescheduled_dt",
            "last_consecutive_reschedules",
        ]
