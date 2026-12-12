from __future__ import annotations

from typing import Any

from google.cloud import batch_v1

from gcpwn.core.resource import GcpListResource
from gcpwn.core.utils.module_helpers import gapic_list_locations, wildcard_resolver_for

# Tier 1: locations/- confirmed supported (live-tested)
# Fallback uses native GAPIC list_locations
resolve_locations = wildcard_resolver_for(
    "batch",
    list_locations_fn=lambda creds, pid: gapic_list_locations(batch_v1.BatchServiceClient, creds, pid),
)


class BatchJobsResource(GcpListResource):
    """List/get Batch jobs per project+location via the batch_v1 GAPIC client."""

    TABLE_NAME = "batch_jobs"
    COLUMNS = ["location", "job_id", "name", "uid", "create_time", "status_state"]
    SERVICE_LABEL = "Batch"
    ACTION_RESOURCE_TYPE = "jobs"
    LIST_PERMISSION = "batch.jobs.list"
    GET_PERMISSION = "batch.jobs.get"
    LIST_API_NAME = "batch.projects.locations.jobs.list"
    GET_API_NAME = "batch.projects.locations.jobs.get"
    LIST_METHOD = "list_jobs"
    GET_METHOD = "get_job"
    ID_FIELD = "job_id"
    # parent = projects/<p>/locations/<loc> and list recorded as a project-scope perm (base default)

    def _build_client(self, session):
        try:
            from google.cloud import batch_v1  # type: ignore
        except Exception as exc:  # pragma: no cover
            raise RuntimeError(
                "Batch enumeration requires the `google-cloud-batch` package with `batch_v1` support."
            ) from exc
        return batch_v1.BatchServiceClient(credentials=session.credentials)

    def _extra_save_fields(self, raw: dict[str, Any]) -> dict[str, Any]:
        status = raw.get("status")
        state = status.get("state") if isinstance(status, dict) else ""
        return {"status_state": state or raw.get("status_state") or ""}

    def create(self, *, parent: str, job_id: str, job) -> object:
        from google.cloud import batch_v1
        return self.client.create_job(
            request=batch_v1.CreateJobRequest(parent=parent, job_id=job_id, job=job)
        )

    def delete(self, *, name: str) -> None:
        from google.cloud import batch_v1
        self.client.delete_job(request=batch_v1.DeleteJobRequest(name=name))

    def poll(self, *, job_name: str, timeout: int = 600, interval: int = 15):
        import time
        from google.cloud import batch_v1
        terminal = frozenset({
            batch_v1.JobStatus.State.SUCCEEDED,
            batch_v1.JobStatus.State.FAILED,
            batch_v1.JobStatus.State.DELETION_IN_PROGRESS,
        })
        deadline = time.time() + timeout
        last_state = "UNKNOWN"
        last_job = None
        while time.time() < deadline:
            try:
                job = self.client.get_job(request=batch_v1.GetJobRequest(name=job_name))
                last_job = job
                raw = job.status.state
                last_state = batch_v1.JobStatus.State(raw).name
                if raw in terminal:
                    return last_state, last_job
            except Exception:
                return "UNKNOWN", None
            time.sleep(interval)
        return last_state, last_job
