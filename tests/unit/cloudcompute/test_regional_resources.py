"""Regression test for compute regional resource enumeration.

Region-scoped resources (region_disks, region_instant_snapshots, resource_policies)
have no aggregated_list. When called without a region, the Tier 2/3 fallback must
fire and fan out per-region rather than silently returning [].
"""

from __future__ import annotations


def test_gapic_resource_list_without_region_fans_out_per_region_when_no_aggregated_list():
    """When a regional GAPIC resource has no aggregated_list and is called without a
    region, it must trigger the Tier 2/3 per-region fan-out (not silently return [])."""
    from gcpwn.modules.gcp.cloudcompute.utilities.helpers import (
        CloudComputeGapicResource,
        CloudComputeGapicResourceSpec,
    )

    class _FakeSession:
        credentials = object()
        debug = False

    class _NoAggregatedListClient:
        """Simulates region_disks / region_instant_snapshots: no aggregated_list."""
        def __init__(self):
            self.list_requests = []

        def list(self, request=None):
            self.list_requests.append(dict(request or {}))
            return iter([{"name": "disk-1"}])
        # aggregated_list intentionally absent

    spec = CloudComputeGapicResourceSpec(
        component_key="region_disks",
        table_name="cloudcompute_region_disks",
        summary_columns=("name",),
        client_attr="RegionDisksClient",
        permission_prefix="compute.disks.",
        action_resource_type="region_disks",
        get_param_name="disk",
        location_scope="region",
    )

    client = _NoAggregatedListClient()
    res = object.__new__(CloudComputeGapicResource)
    res.session = _FakeSession()
    res.spec = spec
    res.client = client
    res.TABLE_NAME = spec.table_name
    res.COLUMNS = list(spec.summary_columns)
    res.ACTION_RESOURCE_TYPE = spec.action_resource_type
    res.LIST_PERMISSION = "compute.disks.list"
    res.GET_PERMISSION = "compute.disks.get"
    res.TEST_IAM_API_NAME = "compute.disks.testIamPermissions"
    res.TEST_IAM_PERMISSIONS = ()
    res.SUPPORTS_GET = True
    res.SUPPORTS_IAM = True

    # Calling without region must trigger Tier 2/3 fan-out, not return []
    rows = res.list(project_id="my-proj", action_dict=None)
    assert len(client.list_requests) > 0, (
        "Without aggregated_list, list() must fan out per region (Tier 2/3 fallback); "
        "got zero per-region API calls."
    )
    assert len(rows) > 0, (
        "Per-region fan-out must return rows from client.list(); "
        "got empty result instead of per-region data."
    )
