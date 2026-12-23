"""Exercise the installed triggers, not a Python approximation of their SQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event

import pgtrigger
import pytest
from django.apps import apps
from django.db import connection, transaction
from django.db.models import F
from django.utils import timezone

from osidb.models import (
    Affect,
    AffectCVSS,
    AliasLabel,
    BULabel,
    CollaboratorLabel,
    CollaboratorLabelDefinition,
    Flaw,
    FlawChangeEvent,
    FlawComment,
    FlawLabel,
    FlawSource,
    ProductFamilyLabel,
    Tracker,
    WorkflowLabel,
)
from osidb.tests.factories import (
    AffectCVSSFactory,
    AffectFactory,
    FlawAcknowledgmentFactory,
    FlawCommentFactory,
    FlawCVSSFactory,
    FlawFactory,
    FlawReferenceFactory,
    PsModuleFactory,
    PsUpdateStreamFactory,
    TrackerFactory,
    UpstreamDataFactory,
)
from osidb.watermark_triggers import tracked_fields

pytestmark = pytest.mark.unit


def stamp(flaw):
    return FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt


@pytest.fixture
def reset_stamp(reset_events):
    """Set a known past baseline without changing source data."""

    def reset(*flaws):
        baseline = timezone.now() - timedelta(days=1)
        reset_events(flaws, baseline)
        return baseline

    return reset


def db_now():
    with connection.cursor() as cursor:
        cursor.execute("SELECT statement_timestamp()")
        return cursor.fetchone()[0]


@pytest.mark.parametrize("method", ["save", "update", "bulk_update", "raw"])
def test_flaw_business_changes_all_write_paths(method, monkeypatch, reset_stamp):
    flaw = FlawFactory()
    baseline = reset_stamp(flaw)
    before = db_now()
    original_updated = flaw.updated_dt
    if method == "save":
        flaw.title = "changed through save"
        flaw.save(auto_timestamps=False, no_alerts=True)
    else:
        monkeypatch.setattr(Flaw, "save", lambda *a, **kw: pytest.fail("Flaw save"))
        if method == "update":
            Flaw.objects.filter(pk=flaw.pk).update(title="changed through update")
        elif method == "bulk_update":
            flaw.title = "changed through bulk update"
            Flaw.objects.bulk_update([flaw], ["title"])
        else:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE osidb_flaw SET title = 'changed through SQL' WHERE uuid = %s",
                    [flaw.pk],
                )
    assert baseline < before <= stamp(flaw) <= db_now()
    # The existing custom QuerySet injects updated_dt even inside bulk_update;
    # this is legacy behavior, not an UPDATE issued by the watermark trigger.
    if method in {"raw", "save"}:
        flaw.refresh_from_db()
        assert flaw.updated_dt == original_updated


def test_bulk_create_uses_db_clock_and_current_cve():
    objects = FlawFactory.build_batch(20)
    before = db_now()
    Flaw.objects.bulk_create(objects)
    assert FlawChangeEvent.objects.count() == 20
    for flaw in objects:
        watermark = FlawChangeEvent.objects.latest_for_flaw(flaw)
        assert watermark.flaw_id == flaw.pk
        assert before <= watermark.updated_dt <= db_now()


@pytest.mark.parametrize(
    "field,value",
    [
        ("task_key", "OSIM-5827"),
        ("bz_id", 1234567),
        ("mitre_cve_description", "New MITRE description"),
        ("reported_dt", timezone.now() - timedelta(days=10)),
        ("unembargo_dt", timezone.now() + timedelta(days=10)),
    ],
)
def test_required_and_domain_fields(field, value, reset_stamp):
    flaw = FlawFactory()
    baseline = reset_stamp(flaw)
    Flaw.objects.filter(pk=flaw.pk).update(**{field: value})
    assert stamp(flaw) > baseline


@pytest.mark.parametrize(
    "field",
    sorted(
        (
            set(
                next(
                    t
                    for m, t in pgtrigger.registered()
                    if m is Flaw and t.name == "watermark_update"
                ).exclude
            )
            & {f.name for f in Flaw._meta.local_concrete_fields}
        )
        - {"embargoed", "search_vector"}
    ),
)
def test_explicit_exclusions(field, reset_stamp):
    flaw = FlawFactory()
    baseline = reset_stamp(flaw)
    if field in {"acl_read", "acl_write"}:
        value = F(field)  # same-visibility ACL edits have separate coverage
    elif field == "meta_attr":
        value = {"watermark": "excluded"}
    elif field in {"aegis_meta", "assist_meta"}:
        value = {"watermark": "excluded"}
    elif field == "classification_meta":
        value = ["excluded"]
    else:
        value = timezone.now() + timedelta(days=1)
    Flaw.objects.filter(pk=flaw.pk).update(**{field: value})
    assert stamp(flaw) == baseline


def test_noop_empty_statement_and_computed_search_vector(reset_stamp):
    flaw = FlawFactory()
    baseline = reset_stamp(flaw)
    Flaw.objects.filter(pk=flaw.pk).update(title=F("title"))
    Flaw.objects.filter(pk=flaw.pk).update(search_vector=None)
    Flaw.objects.none().update(title="nothing")
    assert stamp(flaw) == baseline


def test_visibility_counts_but_acl_only_same_visibility_does_not(
    public_read_groups, public_write_groups, embargoed_read_groups, reset_stamp
):
    flaw = FlawFactory(embargoed=False)
    baseline = reset_stamp(flaw)
    # A noncanonical read array still maps to PUBLIC in the generated expression.
    Flaw.objects.filter(pk=flaw.pk).update(
        acl_read=public_read_groups + public_write_groups
    )
    assert stamp(flaw) == baseline
    Flaw.objects.filter(pk=flaw.pk).update(acl_read=embargoed_read_groups)
    assert stamp(flaw) > baseline


@pytest.mark.parametrize(
    "factory,field,value",
    [
        (AffectFactory, "impact", "LOW"),
        (FlawCommentFactory, "text", "edited comment"),
        (FlawReferenceFactory, "description", "edited reference"),
        (FlawAcknowledgmentFactory, "name", "edited acknowledgment"),
        (FlawCVSSFactory, "comment", "edited CVSS"),
    ],
)
def test_direct_child_create_update_reassign_delete(
    factory, field, value, monkeypatch, reset_stamp
):
    old, new = FlawFactory.create_batch(2, source=FlawSource.REDHAT)
    baseline = reset_stamp(old, new)
    child = factory(flaw=old)
    assert stamp(old) > baseline
    if field == "impact" and child.impact == value:
        value = "CRITICAL"
    monkeypatch.setattr(Flaw, "save", lambda *a, **kw: pytest.fail("Flaw save"))
    baseline = reset_stamp(old, new)
    type(child).objects.filter(pk=child.pk).update(**{field: value})
    assert stamp(old) > baseline
    assert stamp(new) == baseline
    baseline = reset_stamp(old, new)
    type(child).objects.filter(pk=child.pk).update(flaw=new)
    assert stamp(old) > baseline
    assert stamp(new) > baseline
    baseline = reset_stamp(old, new)
    child.refresh_from_db()
    child.delete()
    assert stamp(old) == baseline
    assert stamp(new) > baseline


def test_affect_cvss_old_and_new_parent(reset_stamp):
    old, new = FlawFactory.create_batch(2)
    old_affect, new_affect = AffectFactory(flaw=old), AffectFactory(flaw=new)
    baseline = reset_stamp(old, new)
    child = AffectCVSSFactory(affect=old_affect)
    assert stamp(old) > baseline
    baseline = reset_stamp(old, new)
    AffectCVSS.objects.filter(pk=child.pk).update(affect=new_affect)
    assert stamp(old) > baseline and stamp(new) > baseline
    baseline = reset_stamp(old, new)
    child.delete()
    assert stamp(new) > baseline


@pytest.mark.parametrize(
    "model,kwargs,field,value",
    [
        (AliasLabel, {}, "name", "renamed alias"),
        (BULabel, {"state": "NEW"}, "state", "DONE"),
        (CollaboratorLabel, {"state": "NEW"}, "contributor", "analyst"),
        (ProductFamilyLabel, {"relevant": True}, "relevant", False),
        (WorkflowLabel, {"reason": "initial"}, "reason", "changed"),
    ],
)
def test_concrete_label_tables(model, kwargs, field, value, reset_stamp):
    flaw = FlawFactory()
    if model is CollaboratorLabel:
        CollaboratorLabelDefinition.objects.create(name="watermark label")
    baseline = reset_stamp(flaw)
    label = model.objects.create(flaw=flaw, name="watermark label", **kwargs)
    assert stamp(flaw) > baseline
    baseline = reset_stamp(flaw)
    # Updating local subclass fields alone never updates the base label table.
    model.objects.filter(pk=label.pk).update(**{field: value})
    assert stamp(flaw) > baseline
    baseline = reset_stamp(flaw)
    label.delete()
    assert stamp(flaw) > baseline


def test_base_label_reassignment(reset_stamp):
    old, new = FlawFactory.create_batch(2)
    label = WorkflowLabel.objects.create(flaw=old, name="watermark", reason="why")
    baseline = reset_stamp(old, new)
    FlawLabel.objects.filter(pk=label.pk).update(flaw=new)
    assert stamp(old) > baseline and stamp(new) > baseline


def test_tracker_fields_and_direct_affect_associations(reset_stamp):
    flaws = FlawFactory.create_batch(3, embargoed=False)
    stream = PsUpdateStreamFactory(ps_module=PsModuleFactory(bts_name="bugzilla"))
    affects = [
        AffectFactory(
            flaw=f,
            ps_update_stream=stream.name,
            ps_module=stream.ps_module.name,
            ps_component="shared-component",
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
        )
        for f in flaws[:2]
    ]
    tracker = TrackerFactory(
        affects=affects,
        ps_update_stream=stream.name,
        type=Tracker.TrackerType.BUGZILLA,
        embargoed=False,
    )
    baseline = reset_stamp(*flaws)
    Tracker.objects.filter(pk=tracker.pk).update(status="new tracker status")
    assert stamp(flaws[0]) > baseline and stamp(flaws[1]) > baseline
    assert stamp(flaws[2]) == baseline
    baseline = reset_stamp(*flaws)
    Tracker.objects.filter(pk=tracker.pk).update(resolution="FIXED")
    assert stamp(flaws[0]) > baseline and stamp(flaws[1]) > baseline
    assert stamp(flaws[2]) == baseline
    baseline = reset_stamp(*flaws)
    Tracker.objects.filter(pk=tracker.pk).update(ps_component="new-component")
    assert stamp(flaws[0]) > baseline and stamp(flaws[1]) > baseline
    assert stamp(flaws[2]) == baseline
    baseline = reset_stamp(*flaws)
    # Reverse FK manager .remove/.add/.clear/.set use bulk UPDATE, not signals.
    tracker.affects.remove(affects[0])
    assert stamp(flaws[0]) > baseline
    assert (
        stamp(flaws[1]) == baseline
    )  # Membership-only changes deliberately do not fan out.
    baseline = reset_stamp(*flaws)
    tracker.affects.add(affects[0])
    assert stamp(flaws[0]) > baseline
    assert stamp(flaws[1]) == baseline
    baseline = reset_stamp(*flaws)
    tracker.affects.clear()
    assert stamp(flaws[0]) > baseline and stamp(flaws[1]) > baseline
    tracker.affects.set(affects)
    baseline = reset_stamp(*flaws)
    # Reassignment notifies both direct parents, but not an unchanged sibling.
    Affect.objects.filter(pk=affects[0].pk).update(flaw=flaws[2])
    assert stamp(flaws[0]) > baseline and stamp(flaws[2]) > baseline
    assert stamp(flaws[1]) == baseline
    Affect.objects.filter(pk=affects[0].pk).update(flaw=flaws[0])
    baseline = reset_stamp(*flaws)
    Affect.objects.filter(pk=affects[0].pk).update(tracker=tracker, flaw=flaws[0])
    assert all(stamp(flaw) == baseline for flaw in flaws)
    baseline = reset_stamp(*flaws)
    Affect.objects.filter(pk=affects[0].pk).update(team="review2-team")
    assert stamp(flaws[0]) > baseline
    assert stamp(flaws[1]) == stamp(flaws[2]) == baseline
    third_affect = AffectFactory(
        flaw=flaws[2],
        ps_update_stream=stream.name,
        ps_module=stream.ps_module.name,
        ps_component="shared-component",
        affectedness=Affect.AffectAffectedness.AFFECTED,
        resolution=Affect.AffectResolution.DELEGATED,
    )
    other_tracker = TrackerFactory(
        affects=[third_affect],
        ps_update_stream=stream.name,
        type=Tracker.TrackerType.BUGZILLA,
        embargoed=False,
    )
    baseline = reset_stamp(*flaws)
    Affect.objects.filter(pk=affects[0].pk).update(tracker=other_tracker)
    assert stamp(flaws[0]) > baseline
    assert stamp(flaws[1]) == stamp(flaws[2]) == baseline
    Affect.objects.filter(pk=affects[0].pk).update(tracker=tracker)
    baseline = reset_stamp(*flaws)
    Affect.objects.filter(pk=affects[0].pk).update(
        affectedness_explanation="local edit"
    )
    assert stamp(flaws[0]) > baseline
    assert stamp(flaws[1]) == stamp(flaws[2]) == baseline
    baseline = reset_stamp(*flaws)
    # Removing an Affect changes its own Flaw, not the Tracker's other Flaws.
    Affect.objects.filter(pk=affects[0].pk).delete()
    assert stamp(flaws[0]) > baseline
    assert stamp(flaws[1]) == baseline
    assert stamp(flaws[2]) == baseline
    baseline = reset_stamp(*flaws)
    tracker.delete()  # ORM SET_NULL on associated Affects
    assert stamp(flaws[0]) == baseline and stamp(flaws[1]) > baseline


def test_bulk_children_deduplicate_parent_and_skip_unchanged_rows(reset_stamp):
    first, untouched = FlawFactory.create_batch(2)
    children = FlawCommentFactory.build_batch(50, flaw=first)
    baseline = reset_stamp(first, untouched)
    FlawComment.objects.bulk_create(children)
    assert stamp(first) > baseline
    assert stamp(untouched) == baseline
    # Count append rows directly; trigger installation itself requires the owner.
    baseline = reset_stamp(first, untouched)
    before_count = FlawChangeEvent.objects.filter(flaw_id=first.pk).count()
    FlawComment.objects.filter(flaw=first).update(text="bulk changed")
    assert stamp(first) > baseline
    assert stamp(untouched) == baseline
    assert FlawChangeEvent.objects.filter(flaw_id=first.pk).count() == before_count + 1
    baseline = stamp(first)
    FlawComment.objects.filter(flaw=first).update(text="bulk changed")
    assert stamp(first) == baseline


def test_monotonic_existing_and_source_timestamps():
    flaw = FlawFactory()
    future = timezone.now() + timedelta(days=2)
    FlawChangeEvent.objects.create(flaw_id=flaw.pk, updated_dt=future)
    Flaw.objects.filter(pk=flaw.pk).update(title="cannot regress")
    assert stamp(flaw) == future
    source_future = future + timedelta(days=1)
    Flaw.objects.filter(pk=flaw.pk).update(local_updated_dt=source_future)
    # An excluded-only legacy write is deliberately not a business change.
    assert stamp(flaw) == future
    FlawCommentFactory(flaw=flaw)
    # Runtime events use the mutation statement clock, not copied legacy dates.
    assert stamp(flaw) == future


def test_rollback_and_scoped_intentional_migration_suppression(reset_stamp):
    flaw = FlawFactory()
    baseline = stamp(flaw)
    with transaction.atomic():
        Flaw.objects.filter(pk=flaw.pk).update(title="rolled back")
        transaction.set_rollback(True)
    assert stamp(flaw) == baseline
    with pgtrigger.ignore("osidb.Flaw:watermark_update"):
        Flaw.objects.filter(pk=flaw.pk).update(title="intentional migration repair")
    assert stamp(flaw) == baseline
    baseline = reset_stamp(flaw)
    Flaw.objects.filter(pk=flaw.pk).update(title="normal maintenance resumes")
    assert stamp(flaw) > baseline


def test_metadata_default_and_registered_coverage():
    assert {f.name for f in tracked_fields(Flaw)} >= {
        "task_key",
        "mitre_cve_description",
        "visibility",
        "title",
        "cve_id",
        "bz_id",
    }
    assert {f.name for f in tracked_fields(WorkflowLabel)} == {
        "flawlabel_ptr",
        "reason",
    }
    registered = [
        (model, trigger)
        for model, trigger in pgtrigger.registered()
        if trigger.name.startswith("watermark_")
    ]
    assert len(registered) == 42
    assert not any(model.__name__ == "UpstreamData" for model, _ in registered)
    for model in apps.get_models():
        if issubclass(model, FlawLabel) and not model._meta.proxy:
            assert len([m for m, _ in registered if m is model]) == 3


def test_upstream_data_is_not_part_of_relevant_tree(reset_stamp):
    flaw = FlawFactory()
    baseline = reset_stamp(flaw)
    upstream = UpstreamDataFactory(flaw=flaw)
    type(upstream).objects.filter(pk=upstream.pk).update(upstream_purls=[])
    upstream.delete()
    assert stamp(flaw) == baseline


@pytest.mark.django_db(transaction=True)
def test_concurrent_shared_parent_statements_are_monotonic(reset_stamp):
    flaw = FlawFactory()
    children = FlawCommentFactory.create_batch(2, flaw=flaw)
    baseline = reset_stamp(flaw)
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('osidb.acl')")
        acl = cursor.fetchone()[0]
    locked, attempted = Event(), Event()

    def writer(index):
        other = connection.copy()
        try:
            with other.cursor() as cursor:
                cursor.execute("SELECT set_config('osidb.acl', %s, false)", [acl])
                cursor.execute("SET statement_timeout = '10s'")
            other.set_autocommit(False)
            with other.cursor() as cursor:
                if index == 1:
                    assert locked.wait(5)
                    attempted.set()
                cursor.execute(
                    "UPDATE osidb_flawcomment SET text = %s WHERE uuid = %s",
                    [f"writer {index}", children[index].pk],
                )
                cursor.execute(
                    "SELECT MAX(updated_dt) FROM osidb_flawchangeevent WHERE flaw_id = %s",
                    [flaw.pk],
                )
                result = cursor.fetchone()[0]
                if index == 0:
                    locked.set()
                    assert attempted.wait(5)
            other.commit()
            return result
        finally:
            other.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(writer, i) for i in range(2)]
        stamps = [f.result(timeout=15) for f in futures]
    assert baseline < stamps[0] <= stamps[1] == stamp(flaw)


@pytest.mark.parametrize("raw", [False, True])
def test_parent_deletion_never_resurrects_live_flaw(raw):
    flaw = FlawFactory()
    pk = flaw.pk
    if not raw:
        affect = AffectFactory(flaw=flaw)
        AffectCVSSFactory(affect=affect)
        FlawCommentFactory(flaw=flaw)
        WorkflowLabel.objects.create(flaw=flaw, name="cascade")
        flaw.delete()
    else:
        # A raw deletion now intentionally leaves the internal projection orphan.
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM osidb_flaw WHERE uuid = %s", [flaw.pk])
    assert FlawChangeEvent.objects.filter(flaw_id=pk).exists()
    assert not Flaw.objects.filter(pk=pk).exists()
