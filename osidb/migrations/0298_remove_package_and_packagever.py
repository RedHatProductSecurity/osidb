from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("osidb", "0297_backfill_tracker_ps_component"),
    ]

    operations = [
        migrations.DeleteModel(
            name="PackageVer",
        ),
        migrations.DeleteModel(
            name="Package",
        ),
    ]
