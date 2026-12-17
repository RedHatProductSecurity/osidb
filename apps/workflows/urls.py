"""
Workflows URLs
"""

import logging

from django.urls import path

from .api import (
    classification,
    healthy,
    index,
    workflows,
)
from .constants import WORKFLOWS_API_VERSION_V1
from .views import classification as graph_classification
from .views import workflows as graph_workflows

logger = logging.getLogger(__name__)

urlpatterns = [
    path("", index.as_view()),
    path("healthy", healthy.as_view()),
    path(f"api/{WORKFLOWS_API_VERSION_V1}/workflows", workflows.as_view()),
    path(
        f"api/{WORKFLOWS_API_VERSION_V1}/workflows/<str:pk>", classification.as_view()
    ),
    path(f"api/{WORKFLOWS_API_VERSION_V1}/graph/workflows", graph_workflows.as_view()),
    path(
        f"api/{WORKFLOWS_API_VERSION_V1}/graph/workflows/<str:pk>",
        graph_classification.as_view(),
    ),
]
