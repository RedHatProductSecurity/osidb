"""Regression coverage for tracker CVE IDs shared by multiple flaws."""

from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.conf import settings
from django.db import connection, transaction
from pghistory.models import Events
from rest_framework.test import APIRequestFactory

from osidb.acls import ACL
from osidb.api_views import AuditView, FlawV1View, FlawView, TrackerV1View, TrackerView
from osidb.core import set_user_acls
from osidb.filters import TrackerFilter, TrackerV1Filter
from osidb.models import Affect, Flaw, Tracker
from osidb.serializer import (
    AffectSerializer,
    AuditSerializer,
    FlawSerializer,
    HistoricalEventSerializer,
    TrackerSerializer,
    TrackerV1Serializer,
)
from osidb.tests.factories import (
    AffectFactory,
    FlawFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
)

pytestmark = [pytest.mark.unit, pytest.mark.enable_signals]


def test_dbfree_projection_joins_all_rls_tables():
    queryset = (
        Flaw.objects.filter(
            affects__tracker_id=uuid4(), affects__tracker__acl_read__isnull=False
        )
        .exclude(cve_id__isnull=True)
        .exclude(cve_id="")
        .order_by("cve_id")
        .values_list("cve_id", flat=True)
        .distinct()
    )
    sql, _ = queryset.query.sql_with_params()
    for table in ("osidb_tracker", "osidb_affect", "osidb_flaw"):
        assert f'"{table}"' in sql


@pytest.mark.parametrize("filter_class", [TrackerFilter, TrackerV1Filter])
@pytest.mark.parametrize(
    "parameter", ["cve_id", "cve_id__in", "cve_ids", "cve_ids__in", "order"]
)
def test_dbfree_filter_sql_uses_visible_relations(filter_class, parameter):
    value = "cve_id" if parameter == "order" else "CVE-2025-1234"
    tracker_filter = filter_class({parameter: value}, queryset=Tracker.objects.all())
    assert tracker_filter.is_valid(), tracker_filter.errors
    sql, _ = tracker_filter.qs.query.sql_with_params()
    assert '"osidb_flaw"' in sql
    assert '"osidb_affect"' in sql


@pytest.mark.parametrize("filter_class", [TrackerFilter, TrackerV1Filter])
@pytest.mark.parametrize(
    "value", ["CVE-2025-9999,", ",CVE-2025-9999", "CVE-2025-9999,,CVE-2025-9998"]
)
def test_dbfree_cve_ids_in_ignores_empty_items(filter_class, value):
    tracker_filter = filter_class(
        {"cve_ids__in": value}, queryset=Tracker.objects.all()
    )
    assert tracker_filter.is_valid(), tracker_filter.errors
    _, params = tracker_filter.qs.query.sql_with_params()
    assert "" not in params


@pytest.mark.parametrize("filter_class", [TrackerFilter, TrackerV1Filter])
def test_dbfree_cve_ids_in_with_only_empty_items_matches_nothing(filter_class):
    tracker_filter = filter_class({"cve_ids__in": ","}, queryset=Tracker.objects.all())
    assert tracker_filter.is_valid(), tracker_filter.errors
    assert tracker_filter.qs.query.is_empty()


def test_dbfree_tracker_and_nested_affect_batching():
    tracker = Tracker(cve_id="CVE-2020-9999")
    assert Tracker._meta.get_field("cve_id").concrete
    assert tracker.cve_id == "CVE-2020-9999"
    for serializer_class in (TrackerSerializer, TrackerV1Serializer):
        with patch.object(Flaw.objects, "filter") as query:
            query.return_value.exclude.return_value.exclude.return_value.order_by.return_value.values_list.return_value.distinct.return_value = [
                (tracker.pk, "CVE-2025-1111")
            ]
            result = serializer_class(
                [tracker, tracker],
                many=True,
                context={"include_fields": ["cve_id", "cve_ids"]},
            ).data
            assert all(item["cve_id"] == "CVE-2025-1111" for item in result)
            assert all(item["cve_ids"] == ["CVE-2025-1111"] for item in result)
            assert query.call_count == 1
    with patch.object(Flaw.objects, "filter") as query:
        query.return_value.exclude.return_value.exclude.return_value.order_by.return_value.values_list.return_value.distinct.return_value = [
            (tracker.pk, "CVE-2025-1111")
        ]
        result = AffectSerializer(
            [Affect(tracker=tracker), Affect(tracker=tracker)],
            many=True,
            context={"include_fields": ["tracker.cve_id", "tracker.cve_ids"]},
        ).data
        assert all(item["tracker"]["cve_ids"] == ["CVE-2025-1111"] for item in result)
        assert query.call_count == 1


def test_dbfree_flaw_page_batches_nested_tracker_cves():
    tracker = Tracker()
    flaws = [Flaw(), Flaw()]
    for flaw in flaws:
        flaw._prefetched_objects_cache = {
            "affects": [Affect(flaw=flaw, tracker=tracker)]
        }
    with patch.object(Flaw.objects, "filter") as query:
        query.return_value.exclude.return_value.exclude.return_value.order_by.return_value.values_list.return_value.distinct.return_value = [
            (tracker.pk, "CVE-2025-1111")
        ]
        result = FlawSerializer(
            flaws,
            many=True,
            context={
                "include_fields": ["affects.tracker.cve_id", "affects.tracker.cve_ids"]
            },
        ).data
    assert all(
        item["affects"][0]["tracker"]["cve_ids"] == ["CVE-2025-1111"] for item in result
    )
    assert query.call_count == 1


@pytest.mark.parametrize("serializer_class", [TrackerSerializer, TrackerV1Serializer])
def test_dbfree_tracker_detail_ignores_legacy_scalar(serializer_class):
    tracker = Tracker(cve_id="CVE-2025-9999")
    with patch.object(Flaw.objects, "filter") as query:
        query.return_value.exclude.return_value.exclude.return_value.order_by.return_value.values_list.return_value.distinct.return_value = [
            "CVE-2025-1111"
        ]
        result = serializer_class(
            tracker, context={"include_fields": ["cve_id", "cve_ids"]}
        ).data
    assert result == {"cve_id": "CVE-2025-1111", "cve_ids": ["CVE-2025-1111"]}


def test_dbfree_direct_audit_view_redacts_tracker_cves():
    row = {
        "pgh_created_at": None,
        "pgh_id": 1,
        "pgh_obj_id": str(uuid4()),
        "pgh_label": "update",
    }
    table = {"object_label": "osidb.Tracker", "audit_label": "osidb.TrackerAudit"}
    with patch(
        "osidb.api_views.pgh_data_from_row",
        side_effect=[
            {"cve_id": "CVE-2025-1111", "status": "open"},
            {"cve_id": "CVE-2025-2222", "status": "new"},
        ],
    ):
        event = AuditView()._event_from_row(table, row, previous={"pgh_id": 0})
    assert event["pgh_data"] == {"status": "open"}
    assert event["pgh_diff"] == {"status": ["new", "open"]}


@pytest.mark.parametrize(
    "diff,expected",
    [
        (None, None),
        (
            {"cve_id": [None, "CVE-2025-1111"], "status": ["new", "open"]},
            {"status": ["new", "open"]},
        ),
    ],
)
def test_dbfree_audit_serializer_handles_null_and_redacts_diffs(diff, expected):
    event = SimpleNamespace(
        pgh_created_at="2025-01-01T00:00:00Z",
        pgh_slug="osidb.TrackerAudit:1",
        pgh_obj_model="osidb.Tracker",
        pgh_obj_id=str(uuid4()),
        pgh_label="update",
        pgh_context=None,
        pgh_diff=diff,
        pgh_data={
            "acl_read": [],
            "acl_write": [],
            "cve_id": "CVE-2025-1111",
            "status": "open",
        },
    )
    data = AuditSerializer(event).data
    assert data["pgh_diff"] == expected
    assert data["pgh_data"] == {"status": "open"}


@pytest.mark.parametrize(
    "slug,expected",
    [
        ("osidb.TrackerAudit:1", {}),
        ("osidb.FlawAudit:1", {"cve_id": [None, "CVE-2025-1111"]}),
    ],
)
def test_history_redacts_only_tracker_cves(slug, expected):
    # BulkHistoryMixin supplies lightweight objects without pgh_obj_model.
    event = SimpleNamespace(
        pgh_created_at="2025-01-01T00:00:00Z",
        pgh_slug=slug,
        pgh_label="update",
        pgh_context=None,
        pgh_diff={"cve_id": [None, "CVE-2025-1111"]},
    )
    assert HistoricalEventSerializer(event).data["pgh_diff"] == expected


@pytest.fixture
def linked_tracker():
    """A tracker linked to two flaws."""
    set_user_acls(settings.ALL_GROUPS)
    module = PsModuleFactory(bts_name="bugzilla")
    stream = PsUpdateStreamFactory(ps_module=module)
    first = FlawFactory(cve_id="CVE-2025-1111", embargoed=False)
    second = FlawFactory(cve_id="CVE-2025-2222", embargoed=False)
    affects = [
        AffectFactory(
            flaw=flaw,
            ps_update_stream=stream.name,
            ps_component="component",
            affectedness=Affect.AffectAffectedness.NEW,
        )
        for flaw in (first, second)
    ]
    tracker = TrackerFactory(
        affects=affects,
        ps_update_stream=stream.name,
        type=Tracker.TrackerType.BUGZILLA,
        embargoed=False,
    )
    tracker.refresh_from_db()
    return tracker, first, second, affects


def assert_cves(tracker, expected):
    tracker.refresh_from_db()
    assert tracker.cve_ids == expected
    data = TrackerSerializer(
        tracker, context={"include_fields": ["cve_id", "cve_ids"]}
    ).data
    assert data["cve_ids"] == expected
    assert data["cve_id"] == (expected[0] if expected else None)


def test_tracker_cve_ids_follow_link_and_unlink(linked_tracker):
    tracker, first, second, affects = linked_tracker
    assert_cves(tracker, [first.cve_id, second.cve_id])

    tracker.affects.remove(affects[0])
    assert_cves(tracker, [second.cve_id])
    tracker.affects.remove(affects[1])
    assert_cves(tracker, [])


def test_duplicate_affects_do_not_duplicate_or_prematurely_remove_cve(linked_tracker):
    tracker, first, second, affects = linked_tracker
    duplicate = AffectFactory(
        flaw=first,
        ps_update_stream=tracker.ps_update_stream,
        ps_component="other-component",
        affectedness=Affect.AffectAffectedness.NEW,
    )
    # Historical or bulk-loaded links need not satisfy tracker validators.
    Affect.objects.filter(pk=duplicate.pk).update(tracker=tracker)
    # QuerySet.update() does not update the already-loaded Python object.
    duplicate.refresh_from_db()
    assert_cves(tracker, [first.cve_id, second.cve_id])
    tracker.affects.remove(affects[0])
    assert_cves(tracker, [first.cve_id, second.cve_id])
    tracker.affects.remove(duplicate)
    assert_cves(tracker, [second.cve_id])


def test_tracker_cve_ids_follow_flaw_changes(linked_tracker):
    tracker, first, second, _ = linked_tracker
    first.cve_id = "CVE-2025-3333"
    first.save()
    assert_cves(tracker, [second.cve_id, first.cve_id])

    second.cve_id = None
    second.save()
    assert_cves(tracker, [first.cve_id])
    first.cve_id = None
    first.save()
    assert_cves(tracker, [])


def test_tracker_serializer_batches_visible_cves(
    linked_tracker, django_assert_num_queries
):
    tracker, first, second, _ = linked_tracker
    with django_assert_num_queries(1):
        data = TrackerSerializer(
            [tracker, tracker],
            many=True,
            context={"include_fields": ["cve_id", "cve_ids"]},
        ).data
    assert data[0]["cve_ids"] == [first.cve_id, second.cve_id]
    assert data[1] == data[0]


def test_affect_serializer_batches_nested_tracker_cves(
    linked_tracker, django_assert_num_queries
):
    tracker, first, second, affects = linked_tracker
    for affect in affects:
        affect.tracker = tracker
    with django_assert_num_queries(1):
        data = AffectSerializer(
            affects,
            many=True,
            context={"include_fields": ["tracker.cve_id", "tracker.cve_ids"]},
        ).data
    assert all(
        item["tracker"]["cve_ids"] == [first.cve_id, second.cve_id] for item in data
    )


def test_tracker_cve_ids_follow_bulk_reassignment(linked_tracker):
    tracker, first, second, affects = linked_tracker
    other = TrackerFactory.build(
        ps_update_stream=tracker.ps_update_stream,
        type=tracker.type,
        embargoed=False,
    )
    other.save(raise_validation_error=False)
    # Reverse-FK add/remove and relink_affects use bulk updates, not save().
    other.affects.add(affects[0])
    assert_cves(tracker, [second.cve_id])
    assert_cves(other, [first.cve_id])


@pytest.mark.django_db(transaction=True)
def test_tracker_cve_projection_during_concurrent_bulk_unlink(linked_tracker):
    tracker, first, second, affects = linked_tracker
    updated = Event()
    commit = Event()
    errors = []

    def unlink():
        try:
            set_user_acls(settings.ALL_GROUPS)
            with transaction.atomic():
                Affect.objects.filter(pk=affects[0].pk).update(tracker=None)
                updated.set()
                if not commit.wait(timeout=10):
                    raise TimeoutError("test did not release the unlink transaction")
        except Exception as exc:
            errors.append(exc)
            updated.set()
        finally:
            connection.close()

    thread = Thread(target=unlink)
    thread.start()
    try:
        assert updated.wait(timeout=10)
        assert not errors
        # Uncommitted link changes are not visible to this separate connection.
        assert tracker.cve_ids == [first.cve_id, second.cve_id]
    finally:
        commit.set()
        thread.join(timeout=15)
    assert not thread.is_alive()
    assert not errors
    assert tracker.cve_ids == [second.cve_id]


def test_tracker_cve_ids_follow_bulk_flaw_update_and_deletion(linked_tracker):
    tracker, first, second, affects = linked_tracker
    third = FlawFactory(cve_id="CVE-2025-3333", embargoed=False)
    Affect.objects.filter(pk=affects[0].pk).update(flaw=third)
    assert_cves(tracker, [second.cve_id, third.cve_id])
    type(third).objects.filter(pk=third.pk).update(cve_id=None)
    assert_cves(tracker, [second.cve_id])
    Affect.objects.filter(pk=affects[1].pk).delete()
    assert_cves(tracker, [])


def test_tracker_api_exposes_all_cve_ids(
    linked_tracker, auth_client, test_api_uri, test_api_v2_uri
):
    tracker, first, second, _ = linked_tracker
    for api in (test_api_uri, test_api_v2_uri):
        response = auth_client().get(f"{api}/trackers/{tracker.uuid}")
        assert response.status_code == 200
        assert response.data["cve_ids"] == [first.cve_id, second.cve_id]
        assert response.data["cve_id"] == first.cve_id
        response = auth_client().get(f"{api}/trackers?cve_ids={second.cve_id}")
        assert response.status_code == 200
        assert response.data["count"] == 1


def test_cve_ids_in_ignores_empty_stored_ids_and_csv_items(linked_tracker):
    tracker, first, second, _ = linked_tracker
    # Bulk writes can preserve an empty string even though Flaw.save() normally
    # converts it to NULL; neither value belongs in the projected CVE IDs.
    Flaw.objects.filter(pk=first.pk).update(cve_id="")
    assert tracker.cve_ids == [second.cve_id]
    request_factory = APIRequestFactory()
    for view in (TrackerView, TrackerV1View):
        for value, expected_count in (
            ("CVE-2025-9999,", 0),
            (",", 0),
            (f",{second.cve_id},", 1),
        ):
            response = view.as_view({"get": "list"})(
                request_factory.get("/trackers/", {"cve_ids__in": value})
            )
            assert response.status_code == 200
            assert response.data["count"] == expected_count


@pytest.mark.enable_rls
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("hidden_entity", ["flaw", "affect", "both"])
def test_tracker_api_hides_cves_of_inaccessible_flaws(
    linked_tracker, hidden_entity, refresh_v1_view
):
    tracker, hidden_flaw, visible_flaw, affects = linked_tracker
    # Model a historical/collector link that bypassed tracker validation.
    set_user_acls(settings.ALL_GROUPS)
    if hidden_entity in ("flaw", "both"):
        type(hidden_flaw).objects.filter(pk=hidden_flaw.pk).update(
            acl_read=ACL.EMBARGO.uuid_read, acl_write=ACL.EMBARGO.uuid_write
        )
    if hidden_entity in ("affect", "both"):
        Affect.objects.filter(pk=affects[0].pk).update(
            acl_read=ACL.EMBARGO.uuid_read, acl_write=ACL.EMBARGO.uuid_write
        )
    # The old physical scalar must not affect any new API representation.
    Tracker.objects.filter(pk=tracker.pk).update(cve_id=visible_flaw.cve_id)
    Tracker.objects.filter(pk=tracker.pk).update(cve_id=hidden_flaw.cve_id)
    middle_flaw = FlawFactory(cve_id="CVE-2025-1500", embargoed=False)
    middle_affect = AffectFactory(
        flaw=middle_flaw,
        ps_update_stream=tracker.ps_update_stream,
        ps_component="component",
        affectedness=Affect.AffectAffectedness.NEW,
    )
    middle_tracker = TrackerFactory(
        affects=[middle_affect],
        ps_update_stream=tracker.ps_update_stream,
        type=tracker.type,
        embargoed=False,
    )
    # The v1 API reads a materialized view, not the live Affect table.
    refresh_v1_view()
    set_user_acls(settings.PUBLIC_READ_GROUPS)

    # The model projection, like the API, checks both Affect and Flaw RLS.
    visible_tracker = Tracker.objects.get(pk=tracker.pk)
    assert visible_tracker.cve_ids == [visible_flaw.cve_id]
    assert visible_tracker.cve_id == hidden_flaw.cve_id  # legacy physical value

    events = AuditSerializer(Events.objects.tracks(tracker), many=True).data
    assert events
    assert any(
        event["pgh_label"] == "update" and event["pgh_diff"] is not None
        for event in events
    )
    for event in events:
        assert "cve_id" not in event["pgh_data"]
        assert "cve_ids" not in event["pgh_data"]
        assert event["pgh_diff"] is None or isinstance(event["pgh_diff"], dict)
        if event["pgh_diff"] is not None:
            assert "cve_id" not in event["pgh_diff"]
            assert "cve_ids" not in event["pgh_diff"]

    request_factory = APIRequestFactory()
    audit = AuditView.as_view({"get": "list"})(
        request_factory.get(
            "/audit/", {"pgh_obj_model": "osidb.Tracker", "pgh_obj_id": tracker.pk}
        )
    )
    assert audit.status_code == 200
    assert audit.data["count"] > 0
    for event in audit.data["results"]:
        assert "cve_id" not in event["pgh_data"]
        assert "cve_ids" not in event["pgh_data"]
        assert "cve_id" not in event["pgh_diff"]
        assert "cve_ids" not in event["pgh_diff"]

    for view in (TrackerView, TrackerV1View):
        detail = view.as_view({"get": "retrieve"})(
            request_factory.get("/trackers/"), pk=tracker.pk
        )
        assert detail.status_code == 200
        assert detail.data["cve_ids"] == [visible_flaw.cve_id]
        assert detail.data["cve_id"] == visible_flaw.cve_id

        for parameter in ("cve_id", "cve_id__in", "cve_ids", "cve_ids__in"):
            response = view.as_view({"get": "list"})(
                request_factory.get("/trackers/", {parameter: hidden_flaw.cve_id})
            )
            assert response.status_code == 200
            assert response.data["count"] == 0

        ordered = view.as_view({"get": "list"})(
            request_factory.get("/trackers/", {"order": "cve_id"})
        )
        assert [item["uuid"] for item in ordered.data["results"]] == [
            str(middle_tracker.pk),
            str(tracker.pk),
        ]

    for view, path, tracker_field in (
        (FlawView, "tracker", "tracker"),
        (FlawV1View, "trackers", "trackers"),
    ):
        fields = ",".join(
            [
                "uuid",
                "affects.uuid",
                f"affects.{path}.uuid",
                f"affects.{path}.cve_id",
                f"affects.{path}.cve_ids",
            ]
        )
        response = view.as_view({"get": "retrieve"})(
            request_factory.get("/flaws/", {"include_fields": fields}),
            id=str(visible_flaw.pk),
        )
        assert response.status_code == 200
        assert len(response.data["affects"]) == 1
        nested = response.data["affects"][0][tracker_field]
        if isinstance(nested, list):
            assert len(nested) == 1
            nested = nested[0]
        assert nested["cve_ids"] == [visible_flaw.cve_id]
        assert nested["cve_id"] == visible_flaw.cve_id
        assert hidden_flaw.cve_id not in str(response.data)


def test_projection_does_not_modify_legacy_column_or_timestamps(linked_tracker):
    tracker, _, _, _ = linked_tracker
    before = (
        Tracker.objects.filter(pk=tracker.pk).values_list("cve_id", "updated_dt").get()
    )
    TrackerSerializer(tracker, context={"include_fields": ["cve_id", "cve_ids"]}).data
    after = (
        Tracker.objects.filter(pk=tracker.pk).values_list("cve_id", "updated_dt").get()
    )
    assert after == before


@pytest.mark.enable_rls
@pytest.mark.django_db(transaction=True)
def test_projection_does_not_reveal_hidden_tracker(linked_tracker, refresh_v1_view):
    _, _, _, affects = linked_tracker
    hidden_tracker = TrackerFactory(
        affects=[affects[0]],
        ps_update_stream=affects[0].ps_update_stream,
        type=Tracker.TrackerType.BUGZILLA,
        embargoed=True,
    )
    refresh_v1_view()
    set_user_acls(settings.PUBLIC_READ_GROUPS)
    assert not Tracker.objects.filter(pk=hidden_tracker.pk).exists()
    assert hidden_tracker.cve_ids == []
    assert TrackerSerializer(
        hidden_tracker, context={"include_fields": ["cve_id", "cve_ids"]}
    ).data == {"cve_id": None, "cve_ids": []}

    request_factory = APIRequestFactory()
    for view, field in ((FlawView, "tracker"), (FlawV1View, "trackers")):
        response = view.as_view({"get": "retrieve"})(
            request_factory.get(
                "/flaws/", {"include_fields": f"uuid,affects.uuid,affects.{field}"}
            ),
            id=str(affects[0].flaw_id),
        )
        assert response.status_code == 200
        assert len(response.data["affects"]) == 1
        expected = None if field == "tracker" else []
        assert response.data["affects"][0][field] == expected
