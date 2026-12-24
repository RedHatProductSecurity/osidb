from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from rest_framework import serializers

from osidb.serializer import TrackerSerializer

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def bypass_rls():
    """These serializer tests do not access the database."""


@pytest.fixture(autouse=True)
def enable_db_access_for_all_tests():
    """Override the database fixture for these isolated tests."""


@pytest.mark.parametrize("bts_name", ["bugzilla", "jboss"])
@pytest.mark.parametrize(
    "embargoed,private_allowed", [(True, False), (True, True), (False, False)]
)
def test_tracker_creation_private_product_policy(
    monkeypatch, bts_name, embargoed, private_allowed
):
    module = SimpleNamespace(
        bts_name=bts_name, private_trackers_allowed=private_allowed
    )
    stream = SimpleNamespace(ps_module=module)
    monkeypatch.setattr(
        "osidb.serializer.PsUpdateStream.objects.get", lambda **kw: stream
    )
    serializer = TrackerSerializer()
    monkeypatch.setattr(serializer, "_parse_embargo_request_to_acls", Mock())
    reached_existing_check = RuntimeError("reached existing tracker check")
    monkeypatch.setattr(
        serializer, "_check_existing_trackers", Mock(side_effect=reached_existing_check)
    )
    data = {"ps_update_stream": "test-stream", "embargoed": embargoed, "affects": []}

    if embargoed and not private_allowed:
        with pytest.raises(
            serializers.ValidationError, match="does not allow embargoed trackers"
        ):
            TrackerSerializer.create.__wrapped__(serializer, data)
        serializer._check_existing_trackers.assert_not_called()
    else:
        with pytest.raises(RuntimeError, match="reached existing tracker check"):
            TrackerSerializer.create.__wrapped__(serializer, data)
