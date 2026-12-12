from __future__ import annotations

from google.cloud import workflows_v1

from gcpwn.core.resource import GcpListResource
from gcpwn.core.utils.module_helpers import (
    extract_path_segment,
    gapic_list_locations,
    wildcard_resolver_for,
)


# Tier 1: locations/- confirmed supported (live-tested); fallback uses native GAPIC list_locations
resolve_locations = wildcard_resolver_for(
    "cloudworkflows",
    list_locations_fn=lambda creds, pid: gapic_list_locations(workflows_v1.WorkflowsClient, creds, pid),
)


class CloudWorkflowsWorkflowsResource(GcpListResource):
    """List/get Cloud Workflows workflows via the workflows_v1 GAPIC client.

    The offensively interesting field is ``service_account``: a workflow runs
    *as that SA*, so a principal who can create or update a workflow
    (``workflows.workflows.create``/``.update``) gains an oracle to act as it.
    Enumerating existing workflows surfaces which SAs are already wired up as
    workflow identities -- a direct priv-esc signal.
    """

    SERVICE_LABEL = "Cloud Workflows"
    TABLE_NAME = "cloudworkflows_workflows"
    COLUMNS = ["location", "workflow_id", "name", "state", "revision_id", "service_account", "call_log_level", "crypto_key_name"]
    ACTION_RESOURCE_TYPE = "workflows"
    LIST_PERMISSION = "workflows.workflows.list"
    GET_PERMISSION = "workflows.workflows.get"
    ID_FIELD = "workflow_id"

    def _build_client(self, session):
        return workflows_v1.WorkflowsClient(credentials=session.credentials)

    def _list_items(self, parent, **_):
        return self.client.list_workflows(request=workflows_v1.ListWorkflowsRequest(parent=parent))

    def _get_item(self, resource_id, **_):
        return self.client.get_workflow(request=workflows_v1.GetWorkflowRequest(name=resource_id))

    def _extra_save_fields(self, raw):
        return {
            "workflow_id": extract_path_segment(str(raw.get("name", "") or ""), "workflows"),
            "service_account": str(raw.get("service_account", "") or "").strip(),
            "crypto_key_name": str(raw.get("crypto_key_name", "") or "").strip(),
        }

    def create(self, *, parent: str, workflow_id: str, body: dict) -> None:
        """Create a workflow. Fires the LRO but does not poll it (avoids needing workflows.operations.get)."""
        workflow = workflows_v1.Workflow(
            source_contents=body.get("sourceContents", ""),
            service_account=body.get("serviceAccount", ""),
        )
        self.client.create_workflow(request=workflows_v1.CreateWorkflowRequest(
            parent=parent,
            workflow_id=workflow_id,
            workflow=workflow,
        ))

    def poll_active(self, *, name: str, deadline: float, debug: bool = False) -> bool:
        """Poll until the workflow reaches ACTIVE state or deadline passes. Returns True if ACTIVE."""
        import time
        from google.cloud import workflows_v1
        client = workflows_v1.WorkflowsClient(credentials=self.session.credentials)
        while time.time() < deadline:
            try:
                wf = client.get_workflow(request=workflows_v1.GetWorkflowRequest(name=name))
                if wf.state == workflows_v1.Workflow.State.ACTIVE:
                    return True
            except Exception as e:
                if debug:
                    print(f"  [poll-workflow] GET error: {e}")
            time.sleep(5)
        return False

    def delete(self, *, name: str) -> None:
        """Delete a workflow. Fires the LRO but does not poll it."""
        try:
            self.client.delete_workflow(request=workflows_v1.DeleteWorkflowRequest(name=name))
        except Exception:
            pass


class CloudWorkflowsExecutionsResource:
    """Thin wrapper around the Cloud Workflows Executions API."""

    def __init__(self, session):
        self.session = session

    def create(self, *, workflow_name: str):
        """Start a new execution of the given workflow."""
        from google.cloud.workflows import executions_v1
        client = executions_v1.ExecutionsClient(credentials=self.session.credentials)
        return client.create_execution(request=executions_v1.CreateExecutionRequest(
            parent=workflow_name,
            execution=executions_v1.Execution(),
        ))

    def get(self, *, exec_name: str):
        """Fetch the current state of an execution."""
        from google.cloud.workflows import executions_v1
        client = executions_v1.ExecutionsClient(credentials=self.session.credentials)
        return client.get_execution(request=executions_v1.GetExecutionRequest(name=exec_name))
