from __future__ import annotations


from google.cloud import redis_v1

from gcpwn.core.utils.enum_framework import Component, REGION, parse_enum_args, run_components
from gcpwn.core.utils.module_helpers import gapic_list_locations, region_resolver_for, wildcard_resolver_for
from gcpwn.modules.gcp.memorystore.utilities.cluster_helpers import MemorystoreRedisClusterResource
from gcpwn.modules.gcp.memorystore.utilities.helpers import MemorystoreRedisResource
from gcpwn.modules.gcp.memorystore.utilities.valkey_helpers import MemorystoreValkeyResource

_memorystore_list_locations = lambda creds, pid: gapic_list_locations(redis_v1.CloudRedisClient, creds, pid)

# Redis instances and clusters support locations/- wildcard; Valkey uses per-region.
# Tier 1: locations/- confirmed supported (live-tested)
_redis_resolver = wildcard_resolver_for("memorystore", list_locations_fn=_memorystore_list_locations)
# Tier 2→3: native GAPIC list_locations (confirmed); falls back to static list
_resolve_regions = region_resolver_for("memorystore", list_locations_fn=_memorystore_list_locations)

COMPONENTS = [
    Component("instances", MemorystoreRedisResource, "Cloud Redis Instances", "instances",
              help_text="Enumerate Memorystore Redis instances", scope=REGION,
              columns=["name", "display_name", "state_output", "location_id", "host", "port", "auth_enabled", "auth_string"],
              primary_sort_key="location_id", supports_iam=False,
              manual_id_arg="redis_instance_names",
              manual_help="Instances as projects/<pid>/locations/<location>/instances/<name>.",
              region_resolver=_redis_resolver),
    Component("clusters", MemorystoreRedisClusterResource, "Memorystore Redis Clusters", "clusters",
              help_text="Enumerate Memorystore for Redis Cluster instances (distinct redis_cluster_v1 API)", scope=REGION,
              supports_iam=False,
              manual_id_arg="redis_cluster_names",
              manual_template=("projects", "{project_id}", "locations", 0, "clusters", 1),
              manual_help="Clusters as LOCATION/CLUSTER_ID or projects/<pid>/locations/<location>/clusters/<id>.",
              region_resolver=_redis_resolver),
    Component("valkey", MemorystoreValkeyResource, "Memorystore Valkey Instances", "valkey",
              help_text="Enumerate Memorystore for Valkey instances (memorystore.googleapis.com, distinct from redis.googleapis.com)", scope=REGION,
              supports_iam=False,
              manual_id_arg="valkey_instance_names",
              manual_template=("projects", "{project_id}", "locations", 0, "instances", 1),
              manual_help="Instances as LOCATION/INSTANCE_ID or projects/<pid>/locations/<location>/instances/<id>."),
]


def _parse_args(user_args):
    return parse_enum_args(
        user_args,
        COMPONENTS,
        description="Enumerate Memorystore resources",
        region_label="regions",
        region_all_help="Enumerate all regions",
    )


def run_module(user_args, session):
    args = _parse_args(user_args)
    run_components(session, args, components=COMPONENTS, column_name="memorystore_actions_allowed",
                   region_resolver=_resolve_regions, module_name="enum_memorystore")
    return 1
