import pytest

from apps.workflows.serializers import WorkflowSerializer
from apps.workflows.urls import urlpatterns
from apps.workflows.workflow import WorkflowFramework
from osidb.models import (
    Impact,
    WorkflowLabel,
)
from osidb.tests.factories import (
    FlawFactory,
)

pytestmark = pytest.mark.unit


class TestEndpoints(object):
    # workflows/
    def test_index_auth(self, auth_client, test_scheme_host):
        """test authenticated index API endpoint"""
        response = auth_client().get(f"{test_scheme_host}/")
        assert response.status_code == 200
        body = response.json()
        assert body["index"] == [f"/{url.pattern}" for url in urlpatterns]

    def test_index_no_auth(self, client, test_scheme_host):
        """test unauthenticated index API endpoint"""
        response = client.get(f"{test_scheme_host}/")
        assert response.status_code == 200

    # workflows/healthy
    def test_health(self, client, test_scheme_host):
        """test health API endpoint"""
        response = client.get(f"{test_scheme_host}/healthy")
        assert response.status_code == 200

    # workflows
    def test_workflows_auth(self, auth_client, test_api_uri):
        """test authenticated workflows API endpoint"""
        response = auth_client().get(f"{test_api_uri}/workflows")
        assert response.status_code == 200
        body = response.json()
        workflows = WorkflowSerializer(WorkflowFramework().workflows, many=True).data
        assert body["workflows"] == workflows

    def test_workflows_no_auth(self, client, test_api_uri):
        """test unauthenticated workflows API endpoint"""
        response = client.get(f"{test_api_uri}/workflows")
        assert response.status_code == 200

    def test_workflows_condition_in_conditions(self, auth_client, test_api_uri):
        """test that workflows with OR/AND conditions in workflow conditions serialize correctly"""
        response = auth_client().get(f"{test_api_uri}/workflows")
        assert response.status_code == 200
        body = response.json()
        rejected = next(w for w in body["workflows"] if w["name"] == "REJECTED")
        assert len(rejected["conditions"]) == 1
        condition = rejected["conditions"][0]
        assert condition["condition"] == "OR"
        assert len(condition["requirements"]) == 2

    def test_workflows_cve(self, auth_client, test_api_uri):
        """test authenticated workflow classification API endpoint"""
        flaw = FlawFactory()
        response = auth_client().get(f"{test_api_uri}/workflows/{flaw.cve_id}")
        assert response.status_code == 200
        body = response.json()
        assert body["flaw"] == str(flaw.uuid)
        assert "classification" in body
        assert "workflows" not in body

    # workflows/{flaw}
    def test_workflows_uuid(self, auth_client, test_api_uri):
        """test authenticated workflow classification API endpoint"""
        flaw = FlawFactory()
        response = auth_client().get(f"{test_api_uri}/workflows/{flaw.uuid}")
        assert response.status_code == 200
        body = response.json()
        assert body["flaw"] == str(flaw.uuid)
        assert "classification" in body
        assert "workflows" not in body

    def test_workflows_next_state(self, auth_client, test_api_uri):
        """test that next parameter returns the next state with requirement acceptance"""
        flaw = FlawFactory(embargoed=False, task_key="TASK-123")
        response = auth_client().get(f"{test_api_uri}/workflows/{flaw.uuid}?next=true")
        assert response.status_code == 200
        body = response.json()
        assert "next" in body
        next_state = body["next"]
        assert next_state is not None
        assert "accepts" in next_state
        assert "name" in next_state
        assert "requirements" in next_state
        for req in next_state["requirements"]:
            assert "accepts" in req

    def test_workflows_next_state_final(self, auth_client, test_api_uri):
        """test that next is null when flaw is in the final state"""
        flaw = FlawFactory(embargoed=False, task_key="TASK-123")
        WorkflowLabel.objects.create(flaw=flaw, name="rejected")
        response = auth_client().get(f"{test_api_uri}/workflows/{flaw.uuid}?next=true")
        assert response.status_code == 200
        body = response.json()
        assert body["classification"]["workflow"] == "REJECTED"
        assert body["classification"]["state"] == "DONE"
        assert body["next"] is None

    def test_workflows_next_not_included_by_default(self, auth_client, test_api_uri):
        """test that next is not included when parameter is not set"""
        flaw = FlawFactory()
        response = auth_client().get(f"{test_api_uri}/workflows/{flaw.uuid}")
        assert response.status_code == 200
        body = response.json()
        assert "next" not in body

    @pytest.mark.enable_signals
    def test_workflows_history_parameter(self, auth_client, test_api_uri):
        """test that history parameter returns classification change history"""
        flaw = FlawFactory(embargoed=False, task_key="TEST-HIST-1", cwe_id="")
        # Trigger a classification change
        flaw.cwe_id = "CWE-79"
        flaw.save(raise_validation_error=False)

        response = auth_client().get(
            f"{test_api_uri}/workflows/{flaw.uuid}?history=true"
        )
        assert response.status_code == 200
        body = response.json()
        assert "history" in body
        assert isinstance(body["history"], list)
        assert body["history"]
        change = body["history"][0]
        assert "timestamp" in change
        assert "state" in change
        assert "workflow" in change
        assert "change_type" in change
        assert "reason" in change

    @pytest.mark.enable_signals
    def test_workflows_history_field_order(self, auth_client, test_api_uri):
        """test that history fields are returned in consistent order"""
        flaw = FlawFactory(embargoed=False, task_key="TEST-HIST-ORDER", cwe_id="CWE-79")

        response = auth_client().get(
            f"{test_api_uri}/workflows/{flaw.uuid}?history=true"
        )
        assert response.status_code == 200
        body = response.json()
        assert "history" in body
        assert len(body["history"]) > 0

        # Verify field order: timestamp, change_type, workflow, state, reason
        change = body["history"][0]
        keys = list(change.keys())
        expected_order = ["timestamp", "change_type", "workflow", "state", "reason"]
        assert keys == expected_order, f"Expected {expected_order}, got {keys}"

    def test_workflows_history_not_included_by_default(self, auth_client, test_api_uri):
        """test that history is not included when parameter is not set"""
        flaw = FlawFactory(embargoed=False)
        response = auth_client().get(f"{test_api_uri}/workflows/{flaw.uuid}")
        assert response.status_code == 200
        body = response.json()
        assert "history" not in body

    def test_workflows_uuid_verbose(self, auth_client, test_api_uri):
        """test authenticated workflow classification API endpoint with verbose parameter"""
        flaw = FlawFactory(task_key="TASK-123")
        response = auth_client().get(
            f"{test_api_uri}/workflows/{flaw.uuid}?verbose=true"
        )
        assert response.status_code == 200
        body = response.json()
        assert body["flaw"] == str(flaw.uuid)
        assert "classification" in body
        assert "workflows" in body

    def test_workflows_uuid_verbose_accepts(self, auth_client, test_api_uri):
        """test that verbose classification includes accepts on workflows, states, and requirements"""
        flaw = FlawFactory(
            embargoed=False, task_key="TASK-VERBOSE", impact=Impact.MODERATE
        )
        response = auth_client().get(
            f"{test_api_uri}/workflows/{flaw.uuid}?verbose=true"
        )
        assert response.status_code == 200
        body = response.json()

        selected_workflow = None
        for wf in body["workflows"]:
            assert "accepts" in wf, f"workflow {wf['name']} missing accepts"
            assert isinstance(wf["accepts"], bool)
            assert "classified_state" in wf

            if wf["accepts"]:
                selected_workflow = wf
                assert wf["classified_state"] is not None
            else:
                assert wf["classified_state"] is None

            for condition in wf.get("conditions", []):
                assert "accepts" in condition
                assert list(condition.keys())[0] == "accepts"

            for state in wf["states"]:
                assert "accepts" in state, f"state {state['name']} missing accepts"
                assert isinstance(state["accepts"], bool)
                assert list(state.keys())[0] == "accepts"

                for req in state["requirements"]:
                    assert "accepts" in req, (
                        f"requirement {req['name']} missing accepts"
                    )
                    assert isinstance(req["accepts"], bool)
                    assert list(req.keys())[0] == "accepts"

        assert selected_workflow is not None
        classified = selected_workflow["classified_state"]
        assert classified == body["classification"]["state"]

    def test_workflows_verbose_rejected_workflow(self, auth_client, test_api_uri):
        """test verbose classification for a flaw in the REJECTED workflow with OR condition"""
        flaw = FlawFactory(embargoed=False, task_key="TASK-123")
        WorkflowLabel.objects.create(flaw=flaw, name="rejected")
        response = auth_client().get(
            f"{test_api_uri}/workflows/{flaw.uuid}?verbose=true"
        )
        assert response.status_code == 200
        body = response.json()
        assert body["classification"]["workflow"] == "REJECTED"
        assert body["classification"]["state"] == "DONE"

        rejected_wf = next(w for w in body["workflows"] if w["name"] == "REJECTED")
        assert rejected_wf["accepts"] is True
        assert rejected_wf["classified_state"] == "DONE"

        or_condition = rejected_wf["conditions"][0]
        assert or_condition["accepts"] is True
        assert or_condition["condition"] == "OR"
        assert len(or_condition["requirements"]) == 2
        for req in or_condition["requirements"]:
            assert "accepts" in req

    def test_workflows_verbose_condition_structure(self, auth_client, test_api_uri):
        """test that verbose classification serializes all condition types correctly"""
        flaw = FlawFactory(embargoed=False, task_key="TASK-123")
        response = auth_client().get(
            f"{test_api_uri}/workflows/{flaw.uuid}?verbose=true"
        )
        assert response.status_code == 200
        body = response.json()

        for wf in body["workflows"]:
            for condition in wf["conditions"]:
                assert "accepts" in condition
                if "condition" in condition:
                    assert condition["condition"] in ("AND", "OR")
                    assert "requirements" in condition
                    for req in condition["requirements"]:
                        assert "accepts" in req
                        assert "name" in req
                else:
                    assert "name" in condition
                    assert "description" in condition

    def test_workflows_uuid_non_existing(self, auth_client, test_api_uri):
        """test authenticated workflow classification API endpoint with non-exising flaw"""
        response = auth_client().get(
            f"{test_api_uri}/workflows/35d1ad45-0dba-41a3-bad6-5dd36d624ead"
        )
        assert response.status_code == 404

    def test_workflows_uuid_no_auth(self, client, test_api_uri):
        """test unauthenticated workflow classification API endpoint"""
        flaw = FlawFactory(embargoed=False)
        response = client.get(f"{test_api_uri}/workflows/{flaw.uuid}")
        assert response.status_code == 200

    # graph/workflows
    def test_graph_workflows(self, auth_client, test_api_uri):
        """test graph workflows endpoint renders all registered workflows"""
        response = auth_client().get(f"{test_api_uri}/graph/workflows")
        assert response.status_code == 200
        content = response.content.decode()
        assert "mermaid" in content
        for workflow in WorkflowFramework().workflows:
            assert workflow.name in content
            for state in workflow.states:
                assert state.name in content

    def test_graph_workflows_no_auth(self, client, test_api_uri):
        """test unauthenticated graph workflows endpoint"""
        response = client.get(f"{test_api_uri}/graph/workflows")
        assert response.status_code == 200

    def test_graph_classification(self, auth_client, test_api_uri):
        """test graph classification endpoint renders flaw classification"""
        flaw = FlawFactory(embargoed=False, task_key="TASK-GRAPH")
        response = auth_client().get(f"{test_api_uri}/graph/workflows/{flaw.uuid}")
        assert response.status_code == 200
        content = response.content.decode()
        assert "mermaid" in content
        # classification view renders a legend (absent in the plain workflow view)
        assert "Classified state" in content
        # flaw with no owner is classified in the NEW state
        # and the template applies per-state Mermaid styling
        assert "style NEW" in content
