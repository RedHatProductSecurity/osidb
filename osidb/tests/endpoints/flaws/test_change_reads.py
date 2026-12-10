"""Real PostgreSQL writes discovered through both versions of the public API."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Event

import pytest
from django.conf import settings as django_settings
from django.db import connection, connections, transaction
from django.db.models import F
from django.utils import timezone
from rest_framework.test import APIClient

from osidb.acls import ACL
from osidb.core import (
    restore_user_acl_session,
    set_user_acls,
    snapshot_user_acl_session,
)
from osidb.models import (
    Affect,
    AliasLabel,
    CollaboratorLabel,
    CollaboratorLabelDefinition,
    Flaw,
    FlawChangeEvent,
    FlawCVSS,
    FlawSource,
    Impact,
    NotAffectedJustification,
    Tracker,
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
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.enable_signals,
    pytest.mark.django_db(transaction=True),
]


def db_time():
    with connection.cursor() as cursor:
        cursor.execute("SELECT statement_timestamp()")
        return cursor.fetchone()[0]


def timestamps(instance):
    fields = ["created_dt", "updated_dt"]
    if isinstance(instance, Flaw):
        fields.append("local_updated_dt")
    return type(instance).objects.filter(pk=instance.pk).values(*fields).get()


@pytest.fixture
def graph():
    flaw = FlawFactory(
        embargoed=False,
        source=FlawSource.CUSTOMER,
        impact=Impact.LOW,
        major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
    )
    module = PsModuleFactory(bts_name="bugzilla", private_trackers_allowed=True)
    stream = PsUpdateStreamFactory(ps_module=module)
    affect = AffectFactory(
        flaw=flaw,
        ps_module=module.name,
        ps_update_stream=stream.name,
        affectedness=Affect.AffectAffectedness.NEW,
        resolution=Affect.AffectResolution.NOVALUE,
        impact=Impact.LOW,
        not_affected_justification="",
    )
    return flaw, affect


@pytest.fixture(params=["v1", "v2"])
def api(request, auth_client, refresh_v1_view, monkeypatch):
    monkeypatch.setenv("OSIDB_USE_FLAW_WATERMARK", "true")
    acl = snapshot_user_acl_session()
    try:
        client = auth_client()
    finally:
        restore_user_acl_session(acl)
    base = f"/osidb/api/{request.param}/flaws"

    def get(path="", **params):
        acl = snapshot_user_acl_session()
        try:
            response = client.get(base + path, params)
        finally:
            restore_user_acl_session(acl)
        assert response.status_code == 200, response.content
        return response.json()

    def refresh():
        if request.param == "v1":
            refresh_v1_view()

    return get, refresh


def assert_discovered(get, flaw, old, new):
    for id_type, key in (("uuid", str(flaw.pk)), ("cve_id", flaw.cve_id)):
        pairs = dict(get("/index", id_type=id_type)["results"])
        assert datetime.fromisoformat(pairs[key]) == new
    params = {
        "changed_after": (old + (new - old) / 2).isoformat(),
        "changed_before": new.isoformat(),
    }
    body = get(**params)
    assert body["count"] == 1
    assert [row["uuid"] for row in body["results"]] == [str(flaw.pk)]
    params["changed_before"] = (new - timedelta(microseconds=1)).isoformat()
    assert get(**params)["count"] == 0


@pytest.mark.parametrize("writer", ["update", "bulk_update", "raw_sql"])
@pytest.mark.parametrize("justification_only", [False, True])
def test_bypass_save_write_is_discovered(
    graph, api, writer, justification_only, reset_events, monkeypatch
):
    flaw, affect = graph
    get, refresh = api
    if justification_only:
        Affect.objects.filter(pk=affect.pk).update(
            auto_timestamps=False,
            affectedness=Affect.AffectAffectedness.NOTAFFECTED,
            not_affected_justification=NotAffectedJustification.COMPONENT_NOT_PRESENT,
        )
    control = FlawFactory(embargoed=False)
    refresh()
    old = db_time() - timedelta(days=2)
    reset_events([flaw, control], old)
    before = timestamps(flaw), timestamps(affect)
    changes = {
        "not_affected_justification": NotAffectedJustification.VULN_CODE_NOT_PRESENT,
    }
    if not justification_only:
        changes["affectedness"] = Affect.AffectAffectedness.NOTAFFECTED
    lower = db_time()
    if writer == "update":
        assert (
            Affect.objects.filter(pk=affect.pk).update(auto_timestamps=False, **changes)
            == 1
        )
    elif writer == "bulk_update":
        affect.refresh_from_db()
        for name, value in changes.items():
            setattr(affect, name, value)
        assert Affect.objects.bulk_update([affect], [*changes, "updated_dt"]) == 1
    else:
        with connection.cursor() as cursor:
            if justification_only:
                cursor.execute(
                    "UPDATE osidb_affect SET not_affected_justification = %s"
                    " WHERE uuid = %s",
                    [NotAffectedJustification.VULN_CODE_NOT_PRESENT, affect.pk],
                )
            else:
                cursor.execute(
                    "UPDATE osidb_affect SET not_affected_justification = %s,"
                    " affectedness = %s WHERE uuid = %s",
                    [
                        NotAffectedJustification.VULN_CODE_NOT_PRESENT,
                        Affect.AffectAffectedness.NOTAFFECTED,
                        affect.pk,
                    ],
                )
            assert cursor.rowcount == 1
    new = FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt
    assert old < lower <= new <= db_time()
    assert FlawChangeEvent.objects.latest_for_flaw(control).updated_dt == old
    assert (timestamps(flaw), timestamps(affect)) == before
    refresh()
    assert_discovered(get, flaw, old, new)
    for identity in (str(flaw.pk), flaw.cve_id):
        body = get(f"/{identity}")
        assert datetime.fromisoformat(body["updated_dt"]) == before[0]["updated_dt"]
        assert "local_updated_dt" not in body and "change_events" not in body
        assert len(body["affects"]) == 1
        for name, value in changes.items():
            assert body["affects"][0][name] == value
    with monkeypatch.context() as patch:
        patch.setenv("OSIDB_USE_FLAW_WATERMARK", "false")
        pairs = dict(get("/index")["results"])
        assert (
            datetime.fromisoformat(pairs[str(flaw.pk)]) == before[0]["local_updated_dt"]
        )
        # Both legacy predicates still operate after a real bypass-save write.
        assert (
            get(
                uuid=str(flaw.pk),
                changed_before=before[0]["local_updated_dt"].isoformat(),
            )["count"]
            == 1
        )
    assert FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt == new


def make_child(kind, flaw, affect):
    if kind == "tracker":
        return TrackerFactory(
            affects=[affect],
            embargoed=False,
            type=Tracker.TrackerType.BUGZILLA,
            ps_update_stream=affect.ps_update_stream,
        ), {"status": "read regression status"}
    if kind in ("cvss", "affect_cvss"):
        factory = FlawCVSSFactory if kind == "cvss" else AffectCVSSFactory
        parent = {"flaw": flaw} if kind == "cvss" else {"affect": affect}
        return factory(
            **parent,
            issuer=FlawCVSS.CVSSIssuer.NIST,
            version=FlawCVSS.CVSSVersion.VERSION3,
            vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ), {"vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"}
    if kind == "reference":
        return FlawReferenceFactory(flaw=flaw), {"description": "changed reference"}
    if kind == "acknowledgment":
        return FlawAcknowledgmentFactory(flaw=flaw), {"name": "Changed Reporter"}
    if kind == "comment":
        return FlawCommentFactory(flaw=flaw), {"text": "changed comment"}
    if kind == "alias":
        return AliasLabel.objects.create(flaw=flaw, name="old-alias"), {
            "name": "new-alias"
        }
    assert kind == "collaborator"
    CollaboratorLabelDefinition.objects.create(name="read-regression")
    return CollaboratorLabel.objects.create(flaw=flaw, name="read-regression"), {
        "state": CollaboratorLabel.State.REQ,
    }


@pytest.mark.parametrize(
    "kind",
    [
        "tracker",
        "cvss",
        "affect_cvss",
        "reference",
        "acknowledgment",
        "comment",
        "alias",
        "collaborator",
    ],
)
@pytest.mark.parametrize("writer", ["update", "save"])
def test_child_changes_reach_index_and_window(graph, api, kind, writer, reset_events):
    flaw, affect = graph
    child, changes = make_child(kind, flaw, affect)
    control = FlawFactory(embargoed=False)
    get, refresh = api
    refresh()
    old = db_time() - timedelta(days=2)
    reset_events([flaw, control], old)
    before = timestamps(flaw), timestamps(child)
    lower = db_time()
    if writer == "update":
        assert (
            type(child)
            .objects.filter(pk=child.pk)
            .update(updated_dt=F("updated_dt"), **changes)
            == 1
        )
    else:
        child.refresh_from_db()
        for name, value in changes.items():
            setattr(child, name, value)
        child.save()
    new = FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt
    assert old < lower <= new <= db_time()
    assert FlawChangeEvent.objects.latest_for_flaw(control).updated_dt == old
    child.refresh_from_db()
    for name, value in changes.items():
        assert getattr(child, name) == value
    if writer == "update":
        assert (timestamps(flaw), timestamps(child)) == before
    elif kind in ("cvss", "affect_cvss"):
        # Real pre_save business callback still recomputes the derived score.
        assert child.score == 3.8
    refresh()
    assert_discovered(get, flaw, old, new)


def test_bookkeeping_noop_and_visibility_tradeoff(graph, api, reset_events):
    flaw, affect = graph
    get, refresh = api
    old = db_time() - timedelta(days=2)
    reset_events([flaw], old)
    for changes in (
        {"meta_attr": {"read-regression": "bookkeeping"}},
        {"last_validated_dt": db_time()},
        {"affectedness": affect.affectedness},
        {"acl_write": ACL.INTERNAL.uuid_write},
        {"acl_read": sorted(set(ACL.PUBLIC.uuid_read + ACL.INTERNAL.uuid_read))},
    ):
        Affect.objects.filter(pk=affect.pk).update(auto_timestamps=False, **changes)
        assert FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt == old
    Affect.objects.filter(pk=affect.pk).update(
        auto_timestamps=False,
        acl_read=ACL.INTERNAL.uuid_read,
        acl_write=ACL.INTERNAL.uuid_write,
    )
    new = FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt
    assert new > old
    refresh()
    assert_discovered(get, flaw, old, new)


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_index_exposes_only_identifiers_and_timestamps(version, monkeypatch):
    """Tripwire for the deliberately non-ACL-scoped index.

    With the watermark flag on, the index is served straight from the event
    table and may expose the identifiers and change timestamps of every Flaw,
    including those hidden by row-level security. It must never expose any
    Flaw content, and every row must remain a plain identifier/timestamp pair.
    """
    monkeypatch.setenv("OSIDB_USE_FLAW_WATERMARK", "true")
    marker = "EMBARGOED-TRIPWIRE-3f2a21"
    hidden = FlawFactory(
        embargoed=True,
        title=f"{marker} kernel: flaw",
        comment_zero=f"{marker} comment zero",
        statement=f"{marker} statement",
    )
    client = APIClient()
    base = f"/osidb/api/{version}/flaws"
    for id_type, key in (("uuid", str(hidden.pk)), ("cve_id", hidden.cve_id)):
        response = client.get(base + "/index", {"id_type": id_type})
        assert response.status_code == 200
        # no Flaw content ever leaks, not even for hidden Flaws
        assert marker not in response.content.decode()
        body = response.json()
        assert set(body) == {"results", "dt", "env", "revision", "version"}
        for row in body["results"]:
            assert len(row) == 2
            assert isinstance(row[0], str)
            datetime.fromisoformat(row[1])
        # the identifiers themselves are deliberately exposed
        assert key in dict(body["results"])


@pytest.mark.enable_rls
@pytest.mark.parametrize("version", ["v1", "v2"])
@pytest.mark.parametrize("enabled", [False, True])
def test_index_identity_rendering_rls_order_and_latest_trap(
    version, enabled, monkeypatch, reset_events
):
    monkeypatch.setenv("OSIDB_USE_FLAW_WATERMARK", str(enabled).lower())
    set_user_acls(django_settings.ALL_GROUPS)
    a = FlawFactory(embargoed=False, cve_id="CVE-2026-7654324")
    b = FlawFactory(embargoed=False, cve_id=None)
    hidden = FlawFactory(embargoed=True)
    # Anchor `a`'s events relative to now, not to midnight: the CVE change
    # below appends a trigger event stamped with the current statement time,
    # which must always rank as the latest event regardless of the wall clock.
    recent = timezone.now()
    quiet = recent - timedelta(days=3650)
    reset_events([a], recent - timedelta(hours=2))
    FlawChangeEvent.objects.create(
        flaw_id=a.pk,
        cve_id=a.cve_id,
        updated_dt=recent - timedelta(hours=1),
    )
    reset_events([b], quiet)
    expected = [
        str(pk)
        for pk in Flaw.objects.filter(pk__in=[a.pk, b.pk]).values_list("pk", flat=True)
    ]
    legacy = Flaw.objects.get(pk=b.pk).local_updated_dt
    client = APIClient()
    base = f"/osidb/api/{version}/flaws"
    response = client.get(base + "/index")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"results", "dt", "env", "revision", "version"}
    pairs = body["results"]
    selected = quiet if enabled else legacy
    assert dict(pairs)[str(b.pk)] == selected.isoformat().replace("+00:00", "Z")
    if enabled:
        # The index is deliberately served straight from the event table,
        # which is not ACL-scoped: it exposes only identifiers and timestamps
        # of every Flaw, including those hidden by row-level security, and is
        # ordered by Flaw UUID rather than the legacy (created_dt, uuid).
        # Compare the exact order: the canonical UUID string sort matches the
        # database UUID order, so this detects any wrong ordering.
        assert [row[0] for row in pairs] == sorted(
            [str(a.pk), str(b.pk), str(hidden.pk)]
        )
    else:
        assert [row[0] for row in pairs] == expected
        assert str(hidden.pk) not in dict(pairs)
    if enabled:
        # An older event at 10:00 cannot qualify a Flaw whose latest event is
        # at 12:00: the filters constrain the same latest timestamp.
        response = client.get(
            base,
            {
                "changed_after": (recent - timedelta(minutes=125)).isoformat(),
                "changed_before": (recent - timedelta(minutes=75)).isoformat(),
            },
        )
        assert response.status_code == 200 and response.json()["count"] == 0
    pages = [
        client.get(base, {"limit": 1, "offset": n, "include_fields": "uuid"}).json()
        for n in (0, 1)
    ]
    assert [p["count"] for p in pages] == [2, 2]
    assert [p["results"][0]["uuid"] for p in pages] == expected
    set_user_acls(django_settings.ALL_GROUPS)
    Flaw.objects.filter(pk=a.pk).update(cve_id="CVE-2026-7654325")
    cve_results = client.get(base + "/index", {"id_type": "cve_id"}).json()["results"]
    if enabled:
        # The CVE ID change appends a newer event, so the latest event of `a`
        # carries its new CVE ID. The embargoed Flaw keeps its own entry.
        assert sorted(row[0] for row in cve_results) == sorted(
            ["CVE-2026-7654325", hidden.cve_id]
        )
    else:
        assert [row[0] for row in cve_results] == ["CVE-2026-7654325"]
    set_user_acls(django_settings.ALL_GROUPS)
    Flaw.objects.filter(pk=a.pk).update(cve_id=None)
    cve_results = client.get(base + "/index", {"id_type": "cve_id"}).json()["results"]
    if enabled:
        assert [row[0] for row in cve_results] == [hidden.cve_id]
    else:
        assert cve_results == []
    set_user_acls(django_settings.ALL_GROUPS)


@pytest.mark.parametrize("commit", [False, True])
def test_concurrent_writer_api_visibility_is_atomic(graph, api, commit, reset_events):
    """Separate real connections: uncommitted content/events never leak to API."""
    flaw, affect = graph
    get, refresh = api
    refresh()
    old = db_time() - timedelta(days=2)
    reset_events([flaw], old)
    before = timestamps(flaw), timestamps(affect)
    written, release = Event(), Event()

    def writer():
        connections.close_all()
        try:
            set_user_acls(django_settings.ALL_GROUPS)
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute("SET LOCAL statement_timeout = '10s'")
                    cursor.execute("SET LOCAL lock_timeout = '2s'")
                Affect.objects.filter(pk=affect.pk).update(
                    auto_timestamps=False,
                    affectedness=Affect.AffectAffectedness.NOTAFFECTED,
                    not_affected_justification=NotAffectedJustification.COMPONENT_NOT_PRESENT,
                )
                new = FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt
                assert new > old
                written.set()
                assert release.wait(15), "API reader did not release writer"
                if not commit:
                    transaction.set_rollback(True)
            return new
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(writer)
        try:
            assert written.wait(15), "writer did not reach uncommitted state"
            for id_type, key in (("uuid", str(flaw.pk)), ("cve_id", flaw.cve_id)):
                assert (
                    datetime.fromisoformat(
                        dict(get("/index", id_type=id_type)["results"])[key]
                    )
                    == old
                )
            assert (
                get(changed_after=(old + timedelta(days=1)).isoformat())["count"] == 0
            )
            assert (
                get(f"/{flaw.pk}")["affects"][0]["affectedness"] == affect.affectedness
            )
        finally:
            release.set()
        new = future.result(timeout=20)
    refresh()
    if commit:
        assert_discovered(get, flaw, old, new)
        assert (
            get(f"/{flaw.pk}")["affects"][0]["affectedness"]
            == Affect.AffectAffectedness.NOTAFFECTED
        )
    else:
        assert FlawChangeEvent.objects.latest_for_flaw(flaw).updated_dt == old
        assert get(changed_after=(old + timedelta(days=1)).isoformat())["count"] == 0
        assert get(f"/{flaw.pk}")["affects"][0]["affectedness"] == affect.affectedness
    assert (timestamps(flaw), timestamps(affect)) == before
