"""Regression coverage for ACL-derived filters on related objects."""

import pytest
from django.conf import settings
from django.db import connection
from rest_framework import status

from osidb.acls import ACL
from osidb.core import set_user_acls
from osidb.filters import (
    AffectFilter,
    AffectV1Filter,
    FlawFilter,
    FlawV1Filter,
    TrackerFilter,
    TrackerV1Filter,
)
from osidb.models import Affect, AffectV1, PsModule, Tracker
from osidb.tests.factories import AffectFactory, FlawFactory, TrackerFactory

pytestmark = pytest.mark.unit


def make_affect(flaw, **kwargs):
    return AffectFactory(
        flaw=flaw,
        affectedness=Affect.AffectAffectedness.AFFECTED,
        resolution=Affect.AffectResolution.DELEGATED,
        **kwargs,
    )


def make_tracker(affect, *, embargoed=False):
    ps_module = PsModule.objects.get(name=affect.ps_module)
    return TrackerFactory(
        affects=[affect],
        embargoed=embargoed,
        ps_update_stream=affect.ps_update_stream,
        type=Tracker.BTS2TYPE[ps_module.bts_name],
    )


class TestCrossRelationFilterSQL:
    # Compiling these queries does not require a database connection.
    @pytest.fixture(autouse=True)
    def bypass_rls(self):
        pass

    @pytest.fixture(autouse=True)
    def enable_db_access_for_all_tests(self):
        pass

    @pytest.mark.parametrize(
        ("filter_class", "field"),
        [
            (FlawFilter, "affects__embargoed"),
            (FlawFilter, "affects__visibility"),
            (FlawFilter, "affects__tracker__embargoed"),
            (FlawFilter, "affects__tracker__visibility"),
            (AffectV1Filter, "flaw__embargoed"),
            (FlawV1Filter, "affects__embargoed"),
            (TrackerV1Filter, "affects__embargoed"),
            (TrackerV1Filter, "affects__flaw__embargoed"),
            (AffectFilter, "tracker__embargoed"),
            (AffectFilter, "tracker__visibility"),
            (AffectFilter, "flaw__embargoed"),
            (AffectFilter, "flaw__visibility"),
            (TrackerFilter, "affects__embargoed"),
            (TrackerFilter, "affects__visibility"),
            (TrackerFilter, "affects__flaw__embargoed"),
            (TrackerFilter, "affects__flaw__visibility"),
        ],
    )
    def test_cross_relation_filter_compiles(self, filter_class, field):
        value = "false" if field.endswith("embargoed") else "PUBLIC"
        filters = filter_class(data={field: value})
        assert filters.is_valid(), filters.errors
        sql, _ = filters.qs.query.sql_with_params()
        assert sql


@pytest.fixture
def visibility_graph():
    """Give each related record a different visibility to catch wrong joins."""
    tiers = (ACL.PUBLIC, ACL.INTERNAL, ACL.EMBARGO)
    rows = []
    for i in range(3):
        flaw = FlawFactory(embargoed=False)
        affect = make_affect(flaw)
        tracker = make_tracker(affect)
        acls = (tiers[i], tiers[(i + 1) % 3], tiers[(i + 2) % 3])
        for instance, acl in (
            (flaw, acls[0]),
            (affect, acls[1]),
            (tracker, acls[2]),
        ):
            type(instance).objects.filter(pk=instance.pk).update(
                acl_read=acl.uuid_read, acl_write=acl.uuid_write
            )
        rows.append((flaw, affect, tracker, acls))

    # A flaw may have multiple affects, each on a different tracker.
    extra_affect = make_affect(rows[0][0])
    extra_tracker = make_tracker(extra_affect)
    for instance, acl in ((extra_affect, ACL.INTERNAL), (extra_tracker, ACL.EMBARGO)):
        type(instance).objects.filter(pk=instance.pk).update(
            acl_read=acl.uuid_read, acl_write=acl.uuid_write
        )
    rows.append(
        (
            rows[0][0],
            extra_affect,
            extra_tracker,
            (ACL.PUBLIC, ACL.INTERNAL, ACL.EMBARGO),
        )
    )

    # A tracker may have multiple affects on distinct flaws, with the same
    # stream and component. Both relationships exercise distinct results.
    extra_flaw = FlawFactory(embargoed=False)
    other_affect = make_affect(
        extra_flaw,
        ps_update_stream=rows[0][1].ps_update_stream,
        ps_component=rows[0][1].ps_component,
    )
    Affect.objects.filter(pk=other_affect.pk).update(
        tracker=rows[0][2],
        acl_read=ACL.INTERNAL.uuid_read,
        acl_write=ACL.INTERNAL.uuid_write,
    )
    rows.append(
        (extra_flaw, other_affect, rows[0][2], (ACL.PUBLIC, ACL.INTERNAL, ACL.EMBARGO))
    )

    empty_flaw = FlawFactory(embargoed=False)
    no_tracker = make_affect(empty_flaw)
    empty_tracker = make_tracker(no_tracker)
    # Model validation forbids creating an empty tracker directly. Unlink only
    # after its valid creation to cover existing records with no relations.
    Affect.objects.filter(pk=no_tracker.pk).update(tracker=None)
    return rows, empty_flaw, empty_tracker, no_tracker


RELATED_FILTERS = [
    (FlawFilter, "affects__embargoed", 0, 1),
    (FlawFilter, "affects__visibility", 0, 1),
    (FlawFilter, "affects__tracker__embargoed", 0, 2),
    (FlawFilter, "affects__tracker__visibility", 0, 2),
    (AffectFilter, "tracker__embargoed", 1, 2),
    (AffectFilter, "tracker__visibility", 1, 2),
    (AffectFilter, "flaw__embargoed", 1, 0),
    (AffectFilter, "flaw__visibility", 1, 0),
    (TrackerFilter, "affects__embargoed", 2, 1),
    (TrackerFilter, "affects__visibility", 2, 1),
    (TrackerFilter, "affects__flaw__embargoed", 2, 0),
    (TrackerFilter, "affects__flaw__visibility", 2, 0),
]


@pytest.mark.parametrize(
    ("filter_class", "field", "root_index", "target_index", "value"),
    [
        (*case, value)
        for case in RELATED_FILTERS
        for value in (
            ("true", "false")
            if case[1].endswith("embargoed")
            else ("PUBLIC", "INTERNAL", "EMBARGOED")
        )
    ],
)
def test_related_filter_results(
    visibility_graph, filter_class, field, root_index, target_index, value
):
    rows, empty_flaw, _, no_tracker = visibility_graph
    expected = set()
    for row in rows:
        acl = row[3][target_index]
        matches = (
            (acl == ACL.EMBARGO) == (value == "true")
            if value in ("true", "false")
            else acl == ACL.from_visibility(value)
        )
        if matches:
            expected.add(row[root_index].pk)

    # An affect without a tracker still matches a filter on its public flaw.
    if root_index == 1 and target_index == 0 and value in ("false", "PUBLIC"):
        expected.add(no_tracker.pk)
    if root_index == 0 and target_index == 1 and value in ("false", "PUBLIC"):
        expected.add(empty_flaw.pk)

    filters = filter_class(data={field: value})
    assert filters.is_valid(), filters.errors
    results = list(filters.qs.values_list("pk", flat=True))
    assert set(results) == expected
    assert len(results) == len(expected)


@pytest.mark.parametrize("value", ["true", "false"])
def test_v1_affect_flaw_embargo_filter(visibility_graph, value):
    rows, empty_flaw, _, _ = visibility_graph
    expected = {
        row[0].pk for row in rows if (row[3][0] == ACL.EMBARGO) == (value == "true")
    }
    if value == "false":
        expected.add(empty_flaw.pk)
    with connection.cursor() as cursor:
        cursor.execute("REFRESH MATERIALIZED VIEW affect_v1_mv")
    filters = AffectV1Filter(
        data={"flaw__embargoed": value}, queryset=AffectV1.objects.using("default")
    )
    assert filters.is_valid(), filters.errors
    assert set(filters.qs.values_list("flaw_id", flat=True)) == expected


@pytest.mark.enable_rls
def test_related_filters_respect_rls():
    set_user_acls(settings.ALL_GROUPS)
    public_flaw = FlawFactory(embargoed=False)
    secret_flaw = FlawFactory(embargoed=True)
    public_affect = make_affect(public_flaw)
    secret_affect = make_affect(secret_flaw)
    public_tracker = make_tracker(public_affect)
    make_tracker(secret_affect, embargoed=True)

    # Create a valid public tracker first, then model a stale cross-ACL link:
    # it must not expose an embargoed affect through a public tracker query.
    seed_affect = make_affect(public_flaw)
    public_tracker_with_hidden_affect = make_tracker(seed_affect)
    hidden_affect = make_affect(
        secret_flaw,
        ps_update_stream=seed_affect.ps_update_stream,
        ps_component=seed_affect.ps_component,
    )
    Affect.objects.filter(pk=seed_affect.pk).update(tracker=None)
    Affect.objects.filter(pk=hidden_affect.pk).update(
        tracker=public_tracker_with_hidden_affect
    )

    try:
        set_user_acls(settings.PUBLIC_READ_GROUPS)
        assert list(
            TrackerFilter(data={"affects__flaw__embargoed": "false"}).qs.values_list(
                "pk", flat=True
            )
        ) == [public_tracker.pk]
        assert not FlawFilter(data={"affects__visibility": "EMBARGOED"}).qs.exists()
        assert not TrackerFilter(data={"affects__embargoed": "true"}).qs.exists()
    finally:
        set_user_acls(settings.ALL_GROUPS)


def test_cross_relation_visibility_endpoints(auth_client, test_api_v2_uri):
    flaw = FlawFactory(embargoed=False)
    affect = make_affect(flaw)
    tracker = make_tracker(affect)
    unrelated_affect = make_affect(flaw)
    unrelated_tracker = make_tracker(unrelated_affect)
    Affect.objects.filter(pk=unrelated_affect.pk).update(tracker=None)

    client = auth_client()
    roots = {
        FlawFilter: ("flaws", flaw),
        AffectFilter: ("affects", affect),
        TrackerFilter: ("trackers", tracker),
    }
    for filter_class, field, _, _ in RELATED_FILTERS:
        endpoint, root = roots[filter_class]
        for value, matches in (
            (("false", True), ("true", False))
            if field.endswith("embargoed")
            else (("PUBLIC", True), ("EMBARGOED", False))
        ):
            response = client.get(f"{test_api_v2_uri}/{endpoint}?{field}={value}")
            assert response.status_code == status.HTTP_200_OK
            ids = {result["uuid"] for result in response.json()["results"]}
            assert (str(root.pk) in ids) == matches
            if filter_class == TrackerFilter:
                assert str(unrelated_tracker.pk) not in ids


def test_v1_related_embargo_endpoints(auth_client, test_scheme_host):
    flaw = FlawFactory(embargoed=False)
    affect = make_affect(flaw)
    tracker = make_tracker(affect)
    with connection.cursor() as cursor:
        cursor.execute("REFRESH MATERIALIZED VIEW affect_v1_mv")

    client = auth_client()
    for endpoint, field, obj in (
        ("flaws", "affects__embargoed", flaw),
        ("affects", "flaw__embargoed", affect),
        ("trackers", "affects__embargoed", tracker),
        ("trackers", "affects__flaw__embargoed", tracker),
    ):
        for value, matches in (("false", True), ("true", False)):
            response = client.get(
                f"{test_scheme_host}/api/v1/{endpoint}?{field}={value}"
            )
            assert response.status_code == status.HTTP_200_OK
            ids = {result["uuid"] for result in response.json()["results"]}
            assert (str(obj.pk) in ids) == matches
