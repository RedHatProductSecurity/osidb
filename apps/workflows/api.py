"""
Workflows API endpoints
"""

import logging

from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from osidb.api_views import RudimentaryUserPathLoggingMixin
from osidb.helpers import get_flaw_or_404

from .helpers import str2bool
from .serializers import (
    ClassificationResponseSerializer,
    ClassificationStateSerializer,
    ClassificationWorkflowSerializer,
    WorkflowSerializer,
)
from .workflow import WorkflowFramework

logger = logging.getLogger(__name__)


class index(RudimentaryUserPathLoggingMixin, APIView):
    """index API endpoint"""

    permission_classes = [AllowAny]

    def get(self, request, *args, **kwargs):
        """index API endpoint listing available API endpoints"""
        logger.info("getting index")
        from .urls import urlpatterns

        return Response(
            {
                "index": [f"/{url.pattern}" for url in urlpatterns],
            }
        )


# TODO do we need this when Workflows is baked into OSIDB service ?
class healthy(RudimentaryUserPathLoggingMixin, APIView):
    """unauthenticated health check API endpoint"""

    permission_classes = [AllowAny]

    def get(self, request, *args, **kwargs):
        """
        unauthenticated health check API endpoint
        """
        logger.info("getting status")
        return Response()


class classification(RudimentaryUserPathLoggingMixin, APIView):
    """workflow classification API endpoint"""

    permission_classes = [AllowAny]

    @extend_schema(
        parameters=[
            OpenApiParameter(
                "verbose",
                type={"type": "boolean"},
                location=OpenApiParameter.QUERY,
                description=(
                    "Return also workflows with flaw classification "
                    "which represents the reasoning of the result."
                ),
            ),
            OpenApiParameter(
                "next",
                type={"type": "boolean"},
                location=OpenApiParameter.QUERY,
                description=(
                    "Return the next state in the workflow with its requirements "
                    "and their acceptance status. Null if the flaw is in the final state."
                ),
            ),
            OpenApiParameter(
                "history",
                type={"type": "boolean"},
                location=OpenApiParameter.QUERY,
                description=(
                    "Include classification change history with human-readable reasoning "
                    "for why the classification changed over time."
                ),
            ),
        ],
        responses={200: ClassificationResponseSerializer},
    )
    def get(self, request, pk):
        """
        workflow classification API endpoint

        for flaw identified by UUID or CVE returns its workflow:state classification

        params:

            next - return the next state with requirement acceptance status

            verbose - return also workflows with flaw classification
                      which represents the reasoning of the result

            history - return classification change history with reasoning
        """
        logger.info(f"getting flaw {pk} workflow classification")
        flaw = get_flaw_or_404(pk)
        result = WorkflowFramework().classify(flaw)

        if result is None:
            response = {
                "flaw": flaw.pk,
                "classification": {
                    "workflow": "",
                    "state": "",
                },
            }
        else:
            workflow, state = result
            response = {
                "flaw": flaw.pk,
                "classification": {
                    "workflow": workflow.name,
                    "state": state.name,
                },
            }

            # optional verbose classification context
            verbose = request.GET.get("verbose")
            if verbose is not None:
                if str2bool(verbose, "verbose"):
                    response["workflows"] = ClassificationWorkflowSerializer(
                        WorkflowFramework().workflows,
                        context={"flaw": flaw},
                        many=True,
                    ).data

            # optional next state context
            next_param = request.GET.get("next")
            if next_param is not None:
                if str2bool(next_param, "next"):
                    state_index = workflow.states.index(state)
                    if state_index + 1 < len(workflow.states):
                        next_state = workflow.states[state_index + 1]
                        response["next"] = ClassificationStateSerializer(
                            next_state, context={"flaw": flaw}
                        ).data
                    else:
                        response["next"] = None

            # optional classification history
            history_param = request.GET.get("history")
            if history_param is not None:
                if str2bool(history_param, "history"):
                    # Explicitly order the fields for consistent JSON output
                    # PostgreSQL JSONB doesn't preserve key order, so we rebuild each record
                    response["history"] = [
                        {
                            "timestamp": record.get("timestamp"),
                            "change_type": record.get("change_type"),
                            "workflow": record.get("workflow"),
                            "state": record.get("state"),
                            "reason": record.get("reason"),
                        }
                        for record in flaw.classification_meta
                    ]

        return Response(response)


class workflows(RudimentaryUserPathLoggingMixin, APIView):
    """workflow info API endpoint"""

    permission_classes = [AllowAny]

    def get(self, request, *args, **kwargs):
        """workflow info API endpoint"""
        logger.info("getting workflows")
        return Response(
            {
                "workflows": WorkflowSerializer(
                    WorkflowFramework().workflows,
                    many=True,
                ).data,
            }
        )
