from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("bbsync", "0001_initial"),
    ]

    operations = [
        migrations.DeleteModel(
            name="BugzillaComponent",
        ),
        migrations.DeleteModel(
            name="BugzillaProduct",
        ),
    ]
