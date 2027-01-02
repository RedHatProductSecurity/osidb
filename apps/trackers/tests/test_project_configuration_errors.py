from types import SimpleNamespace
from unittest.mock import patch

import pytest
from rest_framework import status
from rest_framework.test import APIRequestFactory
from rest_framework.views import APIView

from apps.trackers.exceptions import (
    MissingEmbargoStatusError,
    MissingPriorityError,
    MissingSecurityLevelError,
)
from apps.trackers.jira.query import OldTrackerJiraQueryBuilder
from osidb.exception_handlers import exception_handler

pytestmark = pytest.mark.unit


@pytest.fixture
def bypass_rls():
    """These tests mock Jira metadata and do not access the database."""


@pytest.fixture
def enable_db_access_for_all_tests():
    """No database access is needed for these tests."""


@pytest.mark.parametrize(
    "error, field",
    [
        (MissingSecurityLevelError, "Security Level"),
        (MissingPriorityError, "Priority"),
        (MissingEmbargoStatusError, "Embargo Status"),
    ],
)
def test_project_configuration_errors_are_safe_client_errors(error, field):
    class FilingView(APIView):
        authentication_classes = []
        permission_classes = []

        def post(self, request):
            raise error("internal Jira metadata that must not be exposed")

    with patch("osidb.exception_handlers.set_rollback") as rollback:
        response = FilingView.as_view()(APIRequestFactory().post("/trackers"))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert field in response.data["detail"]
    assert "administrator" in response.data["detail"].lower()
    assert "internal Jira metadata" not in response.data["detail"]
    rollback.assert_called_once_with()


@pytest.mark.parametrize("embargoed, private", [(True, False), (False, True)])
@pytest.mark.parametrize("metadata", [None, SimpleNamespace(allowed_values=["Team"])])
def test_missing_security_level_from_builder_is_a_client_error(
    embargoed, private, metadata
):
    builder = OldTrackerJiraQueryBuilder(SimpleNamespace(is_embargoed=embargoed))
    builder.ps_module = SimpleNamespace(
        bts_key="TEST", private_trackers_allowed=private
    )
    builder._query = {"fields": {}}

    class FilingView(APIView):
        authentication_classes = []
        permission_classes = []

        def post(self, request):
            builder.generate_security()

    with patch("apps.trackers.jira.query.JiraProjectFields.objects.filter") as fields:
        fields.return_value.first.return_value = metadata
        response = FilingView.as_view()(APIRequestFactory().post("/trackers"))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert "Security Level" in response.data["detail"]


def test_unexpected_errors_are_not_reclassified():
    assert exception_handler(RuntimeError("unexpected"), {}) is None


def test_public_tracker_does_not_require_security_level():
    builder = OldTrackerJiraQueryBuilder(SimpleNamespace(is_embargoed=False))
    builder.ps_module = SimpleNamespace(bts_key="TEST", private_trackers_allowed=False)
    builder._query = {"fields": {}}

    with patch("apps.trackers.jira.query.JiraProjectFields.objects.filter") as fields:
        fields.return_value.first.return_value = None
        builder.generate_security()

    assert builder._query["fields"]["security"] is None
