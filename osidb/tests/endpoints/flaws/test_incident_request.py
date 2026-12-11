"""
Tests for the IncidentRequestView endpoint.
"""

import pytest
from rest_framework import status

from osidb.models import Flaw
from osidb.tests.factories import FlawFactory

pytestmark = pytest.mark.unit


class TestIncidentRequestView:
    """
    Tests for the incident request endpoint.
    """

    @pytest.mark.parametrize(
        "request_state",
        [
            Flaw.FlawMajorIncident.MAJOR_INCIDENT_REQUESTED,
            Flaw.FlawMajorIncident.EXPLOITS_KEV_REQUESTED,
            Flaw.FlawMajorIncident.MINOR_INCIDENT_REQUESTED,
        ],
    )
    def test_incident_request_happy_path(
        self, auth_client, test_api_uri, request_state
    ):
        """
        Test the happy path: Flaw with major_incident_state = NOVALUE
        requesting to set it to a valid request state.
        """
        # Create a flaw with NOVALUE major incident state
        flaw = FlawFactory(
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            embargoed=False,
        )

        # Prepare request data (comment is accepted but no longer stored)
        request_data = {"kind": request_state, "comment": "some justification"}

        # Make POST request to incident request endpoint
        response = auth_client().post(
            f"{test_api_uri}/flaws/{flaw.uuid}/incident-requests",
            request_data,
            format="json",
        )

        # Assert successful response
        assert response.status_code == status.HTTP_200_OK

        # Refresh flaw from database and verify state change
        flaw.refresh_from_db()
        assert flaw.major_incident_state == request_state

    def test_incident_request_invalid_state(self, auth_client, test_api_uri):
        """
        Test unhappy path: Flaw with major_incident_state = NOVALUE
        requesting to set it to an invalid major_incident_state.
        """
        # Create a flaw with NOVALUE major incident state
        flaw = FlawFactory(
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            embargoed=False,
        )

        # Prepare request data with invalid state (not in request_states())
        request_data = {
            "kind": Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,  # This is not a valid request state
            "comment": "This is a valid comment",
        }

        # Make POST request to incident request endpoint
        response = auth_client().post(
            f"{test_api_uri}/flaws/{flaw.uuid}/incident-requests",
            request_data,
            format="json",
        )

        # Assert validation error
        assert response.status_code == status.HTTP_400_BAD_REQUEST

        # Verify flaw state was not changed
        flaw.refresh_from_db()
        assert flaw.major_incident_state == Flaw.FlawMajorIncident.NOVALUE

    @pytest.mark.parametrize("request_data", [{}, {"comment": ""}])
    def test_incident_request_comment_optional(
        self, auth_client, test_api_uri, request_data
    ):
        """
        The justification comment is no longer stored, so a missing or empty
        comment is accepted and only the state is updated.
        """
        # Create a flaw with NOVALUE major incident state
        flaw = FlawFactory(
            major_incident_state=Flaw.FlawMajorIncident.NOVALUE,
            embargoed=False,
        )

        request_data = {
            "kind": Flaw.FlawMajorIncident.MAJOR_INCIDENT_REQUESTED,
            **request_data,
        }

        # Make POST request to incident request endpoint
        response = auth_client().post(
            f"{test_api_uri}/flaws/{flaw.uuid}/incident-requests",
            request_data,
            format="json",
        )

        # Assert successful response
        assert response.status_code == status.HTTP_200_OK

        # Verify flaw state was changed
        flaw.refresh_from_db()
        assert (
            flaw.major_incident_state == Flaw.FlawMajorIncident.MAJOR_INCIDENT_REQUESTED
        )
