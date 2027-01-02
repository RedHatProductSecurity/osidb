import pytest
from rest_framework.request import Request
from rest_framework.test import APIRequestFactory

from osidb.filters import AffectV1Filter
from osidb.models import AffectV1
from osidb.serializer import AffectV1Serializer

pytestmark = pytest.mark.unit


@pytest.fixture
def bypass_rls():
    """SQL compilation and serializer field selection do not access the database."""


@pytest.fixture
def enable_db_access_for_all_tests():
    """No database is needed for query compilation."""


@pytest.mark.parametrize(
    "params,selected",
    [
        ({}, True),
        ({"exclude_fields": "ps_product"}, False),
        ({"exclude_fields": "uuid,ps_product,trackers.ps_product"}, False),
        ({"exclude_fields": "trackers.ps_product"}, True),
        ({"exclude_fields": "ps_product "}, True),
        ({"exclude_fields": " ps_product"}, True),
        ({"exclude_fields": "uuid,ps_product\t"}, True),
        ({"exclude_fields": "ps_product ,ps_product"}, False),
        ({"exclude_fields": "ps_product, "}, False),
        ({"exclude_fields": "ps_product", "include_fields": "ps_product"}, True),
        ({"exclude_fields": "ps_product", "include_fields": "ps_product.name"}, True),
        ({"exclude_fields": "ps_product", "include_fields": "ps_product "}, False),
        ({"exclude_fields": "ps_product ", "include_fields": "ps_product"}, True),
    ],
)
def test_product_annotation_selection_matches_serializer(params, selected):
    queryset = AffectV1Filter(params, queryset=AffectV1.objects.all()).qs
    sql = str(queryset.query)
    request = Request(APIRequestFactory().get("/affects", params))
    serializer = AffectV1Serializer(context={"request": request})

    assert ("ps_product_name" in sql) is selected
    assert ('"osidb_psmodule"' in sql) is selected
    assert ('"osidb_psproduct"' in sql) is selected
    assert ("ps_product" in serializer.fields) is selected


def test_excluded_product_keeps_live_cve_filter_and_order():
    queryset = AffectV1Filter(
        {
            "exclude_fields": "ps_product,cve_id",
            "cve_id": "CVE-2025-1234",
            "order": "-cve_id",
        },
        queryset=AffectV1.objects.all(),
    ).qs
    sql, params = queryset.query.sql_with_params()

    assert "ps_product_name" not in sql
    # The view's cve_id is a snapshot; filtering has always used the live flaw.
    assert 'JOIN "osidb_flaw"' in sql
    assert '"osidb_flaw"."cve_id"' in sql
    assert '"affect_v1"."cve_id" DESC' in sql
    assert "CVE-2025-1234" in params


def test_excluded_product_annotation_remains_available_for_filtering():
    queryset = AffectV1Filter(
        {"exclude_fields": "ps_product"}, queryset=AffectV1.objects.all()
    ).qs.filter(ps_product_name="product")
    sql, params = queryset.query.sql_with_params()

    assert 'AS "ps_product_name"' not in sql
    assert '"osidb_psmodule"' in sql
    assert "product" in params
