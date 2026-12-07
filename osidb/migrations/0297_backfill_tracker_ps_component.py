import pghistory

from django.contrib.postgres.fields.hstore import KeyTransform
from django.db import migrations
from django.db.models import CharField, OuterRef, Subquery, Value
from django.db.models.functions import Coalesce, NullIf
from osidb.helpers import bypass_rls


@bypass_rls
def forwards_func(apps, schema_editor):
    """
    Backfill the ps_component of existing Trackers from their meta_attr, or their Affects
    if the meta_attr ps_component value is missing/empty.
    """

    with pghistory.context(
        user="OSIDB data migration 0297_backfill_tracker_ps_component",
        source="migration",
        action="backfill_tracker_ps_component",
    ):
        Tracker = apps.get_model("osidb", "Tracker")
        Affect = apps.get_model("osidb", "Affect")

        trackers = Tracker.objects.filter(ps_component="")
        affects = Subquery(Affect.objects.filter(tracker=OuterRef("pk")).order_by("created_dt", "uuid").values("ps_component")[:1])
        trackers.update(ps_component=Coalesce(NullIf(KeyTransform("ps_component", "meta_attr"), Value("")), affects, Value(""), output_field=CharField()))


class Migration(migrations.Migration):
    dependencies = [
        ("osidb", "0296_remove_tracker_insert_insert_and_more"),
    ]

    operations = [
        migrations.RunPython(forwards_func, migrations.RunPython.noop),
    ]
