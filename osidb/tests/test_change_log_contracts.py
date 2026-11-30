"""Internal API boundary, metadata discovery, and legacy writer contracts."""

import pgtrigger
import pytest
from django.db import models
from django.test.utils import isolate_apps
from psycopg import sql as psycopg_sql
from rest_framework.test import APIClient

from osidb.djangoql import FlawQLSchema
from osidb.filters import FlawFilter
from osidb.models import Flaw, FlawChangeEvent
from osidb.tests.factories import FlawCommentFactory, FlawCVSSFactory, FlawFactory
from osidb.watermark_triggers import track_flaw_changes

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_internal_relation_not_exposed(version):
    public = FlawFactory(embargoed=False)
    client = APIClient()
    base = f"/osidb/api/{version}/flaws"
    response = client.get(base, {"include_fields": "uuid,change_events.updated_dt"})
    assert response.status_code == 200
    assert [row["uuid"] for row in response.json()["results"]] == [str(public.pk)]
    assert "change_events" not in response.json()["results"][0]
    assert "change_events" not in FlawQLSchema(Flaw).get_fields(Flaw)
    assert FlawFilter()._filter_fields({"change_events__updated_dt"}) == (
        set(),
        set(),
    )


@pytest.mark.enable_signals
def test_real_metadata_signal_still_updates_legacy_timestamp_without_extra_event():
    flaw = FlawFactory(embargoed=False)
    before = flaw.local_updated_dt
    count = FlawChangeEvent.objects.filter(flaw_id=flaw.pk).count()
    FlawCommentFactory(flaw=flaw)
    flaw.refresh_from_db()
    assert flaw.local_updated_dt > before
    # The metadata signal's excluded-only parent update does not append twice.
    assert FlawChangeEvent.objects.filter(flaw_id=flaw.pk).count() == count + 1


@pytest.mark.parametrize("excluded", [None, "future_json"])
@isolate_apps()
def test_future_business_fields_participate_by_default(excluded):
    class MetadataProbe(models.Model):
        flaw = models.ForeignKey(Flaw, on_delete=models.DO_NOTHING)
        future_text = models.TextField(db_column='future "text" column')
        future_json = models.JSONField()
        future_domain_dt = models.DateTimeField()
        future_visibility = models.GeneratedField(
            expression=models.Value("PUBLIC"),
            output_field=models.CharField(max_length=10),
            db_persist=True,
        )

        class Meta:
            app_label = "change_log_contracts"
            db_table = "change_log_metadata_probe"

    before = list(pgtrigger.registered())
    try:
        track_flaw_changes(exclude=() if excluded is None else (excluded,))(
            MetadataProbe
        )
        triggers = [
            trigger
            for model, trigger in pgtrigger.registered()
            if model is MetadataProbe
        ]
        assert {str(trigger.operation) for trigger in triggers} == {
            "INSERT",
            "UPDATE",
            "DELETE",
        }
        update = next(
            trigger for trigger in triggers if trigger.operation == pgtrigger.Update
        )
        sql = update.compile(MetadataProbe).install_sql
        for name in [
            "future_text",
            "future_json",
            "future_domain_dt",
            "future_visibility",
        ]:
            column = MetadataProbe._meta.get_field(name).column
            quoted = psycopg_sql.Identifier(column).as_string()
            if name == excluded:
                assert quoted not in sql
            else:
                comparison = psycopg_sql.SQL("{} IS DISTINCT FROM {}").format(
                    psycopg_sql.Identifier("o", column),
                    psycopg_sql.Identifier("n", column),
                )
                assert comparison.as_string() in sql
    finally:
        for model, trigger in list(pgtrigger.registered()):
            if model is MetadataProbe:
                trigger.unregister(model)
    assert pgtrigger.registered() == before


@isolate_apps()
def test_lazy_registration_keeps_each_models_configuration_and_inherited_join():
    class FirstProbe(models.Model):
        owner = models.ForeignKey(
            Flaw, on_delete=models.DO_NOTHING, db_column="first_owner"
        )
        ignored = models.TextField()

        class Meta:
            app_label = "change_log_contracts"

    class SecondProbe(FirstProbe):
        other = models.ForeignKey(
            Flaw, on_delete=models.DO_NOTHING, db_column="second_owner"
        )
        content = models.TextField()

        class Meta:
            app_label = "change_log_contracts"

    before = list(pgtrigger.registered())
    try:
        track_flaw_changes(parent="owner", exclude=["ignored"])(FirstProbe)
        track_flaw_changes(parent="owner")(SecondProbe)
        # Both decorators complete before either SQL body is requested. There is
        # no late-bound callback capturing the last model/configuration.
        for model in (FirstProbe, SecondProbe):
            trigger = next(
                t
                for m, t in pgtrigger.registered()
                if m is model and t.name == "watermark_update"
            )
            sql = trigger.compile(model).install_sql
            if model is FirstProbe:
                assert 'SELECT "c"."first_owner" AS flaw_id' in sql
                assert '"o"."ignored" IS DISTINCT FROM "n"."ignored"' not in sql
                assert "second_owner" not in sql
            else:
                assert 'JOIN "change_log_contracts_firstprobe"' in sql
                assert '"p0"."first_owner" AS flaw_id' in sql
                assert '"o"."content" IS DISTINCT FROM "n"."content"' in sql
                assert '"o"."second_owner" IS DISTINCT FROM "n"."second_owner"' in sql
    finally:
        for model, trigger in list(pgtrigger.registered()):
            if model in (FirstProbe, SecondProbe):
                trigger.unregister(model)
    assert pgtrigger.registered() == before


@pytest.mark.enable_signals
def test_real_cvss_business_signal_and_dependent_flaw_save_remain_active():
    flaw = FlawFactory(embargoed=False)
    legacy_before = flaw.local_updated_dt
    event_before = FlawChangeEvent.objects.latest_for_flaw(flaw).pk
    cvss = FlawCVSSFactory(
        flaw=flaw,
        issuer="NIST",
        version="V3",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        score=0,
    )
    cvss.refresh_from_db()
    flaw.refresh_from_db()
    assert cvss.score == 9.8  # populate_cvss_score actually ran.
    assert flaw.local_updated_dt > legacy_before  # Dependent full Flaw save remains.
    assert FlawChangeEvent.objects.latest_for_flaw(flaw).pk > event_before
