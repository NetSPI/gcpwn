from __future__ import annotations

from google.cloud import memorystore_v1beta

from gcpwn.core.resource import GcpListResource


class MemorystoreValkeyResource(GcpListResource):
    """Enumerate Memorystore for Valkey instances via the memorystore_v1beta GAPIC client.

    Distinct API (``memorystore.googleapis.com``) and product from the legacy
    Cloud Memorystore for Redis (``redis.googleapis.com``).  Instances can be
    STANDALONE or CLUSTER mode; both are enumerated by the same API client.

    Offensive signals: ``authorization_mode`` (AUTH_DISABLED / IAM_AUTH /
    TOKEN_AUTH), ``transit_encryption_mode`` (TRANSIT_ENCRYPTION_DISABLED =
    cleartext on the wire), discovery endpoint address/port for direct
    connection attempts.  No testIamPermissions on the client ->
    supports_iam=False.
    """

    SERVICE_LABEL = "Memorystore Valkey"
    TABLE_NAME = "memorystore_valkey_instances"
    COLUMNS = [
        "location",
        "instance_id",
        "name",
        "display_name",
        "state",
        "mode",
        "engine_version",
        "node_type",
        "shard_count",
        "replica_count",
        "size_gb",
        "authorization_mode",
        "transit_encryption_mode",
        "discovery_address",
        "discovery_port",
    ]
    ACTION_RESOURCE_TYPE = "instances"
    LIST_PERMISSION = "memorystore.instances.list"
    GET_PERMISSION = "memorystore.instances.get"
    ID_FIELD = "instance_id"

    def _build_client(self, session):
        return memorystore_v1beta.MemorystoreClient(credentials=session.credentials)

    def _list_items(self, parent, **_):
        return self.client.list_instances(
            request=memorystore_v1beta.ListInstancesRequest(parent=parent)
        )

    def _get_item(self, resource_id, **_):
        return self.client.get_instance(
            request=memorystore_v1beta.GetInstanceRequest(name=resource_id)
        )

    def _extra_save_fields(self, raw):
        def _str(v):
            return str(v) if v is not None else ""

        def _num(v):
            return v if v is not None else ""

        # Pull first discovery endpoint address/port if present
        endpoints = raw.get("discovery_endpoints") or []
        disc_addr = ""
        disc_port = ""
        if endpoints:
            first = endpoints[0] if isinstance(endpoints, list) else None
            if first is not None:
                disc_addr = str(getattr(first, "address", "") or first.get("address", "") if hasattr(first, "get") else getattr(first, "address", ""))
                disc_port = str(getattr(first, "port", "") or "")

        return {
            "state": _str(raw.get("state")),
            "mode": _str(raw.get("mode")),
            "engine_version": _str(raw.get("engine_version")),
            "node_type": _str(raw.get("node_type")),
            "shard_count": _num(raw.get("shard_count")),
            "replica_count": _num(raw.get("replica_count")),
            "size_gb": _num(raw.get("size_gb")),
            "authorization_mode": _str(raw.get("authorization_mode")),
            "transit_encryption_mode": _str(raw.get("transit_encryption_mode")),
            "discovery_address": disc_addr,
            "discovery_port": disc_port,
        }
