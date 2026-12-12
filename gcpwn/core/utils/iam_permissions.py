from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable

from google.iam.v1 import iam_policy_pb2

from gcpwn.core.utils.service_runtime import handle_discovery_error, handle_service_error, rest_call


@lru_cache(maxsize=1)
def _all_unique_permissions() -> tuple[str, ...]:
    # parents[2] is the gcpwn package root (parents[0]=utils, [1]=core, [2]=gcpwn).
    permissions_path = (
        Path(__file__).resolve().parents[2]
        / "modules"
        / "gcp"
        / "resourcemanager"
        / "utilities"
        / "data"
        / "all_project_permissions.txt"
    )
    if not permissions_path.exists():
        permissions_path = Path(__file__).resolve().parents[3] / "scripts" / "all_unique_permissions.txt"
    if not permissions_path.exists():
        return ()
    return tuple(
        line.strip()
        for line in permissions_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )


def permissions_with_prefixes(
    *prefixes: str | Iterable[str],
    exclude_permissions: Iterable[str] | None = None,
) -> tuple[str, ...]:
    normalized_prefixes = tuple(cleaned for prefix in prefixes if (cleaned := str(prefix or "").strip()))
    if not normalized_prefixes:
        return ()

    excluded = {cleaned for permission in exclude_permissions or () if (cleaned := str(permission or "").strip())}

    return tuple(
        permission
        for permission in _all_unique_permissions()
        if any(permission.startswith(prefix) for prefix in normalized_prefixes)
        and permission not in excluded
    )


def call_test_iam_permissions(
    *,
    client: Any,
    resource_name: str,
    permissions: Iterable[str],
    api_name: str,
    service_label: str,
    project_id: str | None = None,
    request_builder: Callable[[str, list[str]], Any] | None = None,
    caller: Callable[[Any], Any] | None = None,
    not_found_label: str | None = None,
    quiet_not_found: bool = False,
    return_not_enabled: bool = False,
) -> list[str]:
    normalized_resource_name = str(resource_name or "").strip()
    normalized_permissions = [str(permission).strip() for permission in permissions or [] if str(permission).strip()]
    if not normalized_resource_name or not normalized_permissions:
        return []

    request = (
        request_builder(normalized_resource_name, normalized_permissions)
        if callable(request_builder)
        else iam_policy_pb2.TestIamPermissionsRequest(
            resource=normalized_resource_name,
            permissions=normalized_permissions,
        )
    )

    def _invoke():
        if callable(caller):
            return caller(request)
        return client.test_iam_permissions(request=request)

    try:
        response = _invoke()
        return list(getattr(response, "permissions", []) or [])
    except Exception as exc:
        result = handle_service_error(
            exc,
            api_name=api_name,
            resource_name=normalized_resource_name,
            service_label=service_label,
            project_id=project_id,
            return_not_enabled=return_not_enabled,
            not_found_label=not_found_label,
            quiet_not_found=quiet_not_found,
        )
        return [] if result in (None, "Not Enabled") else list(result or [])


def call_rest_test_iam_permissions(
    *,
    token: str,
    url: str,
    permissions: Iterable[str],
    timeout: int = 15,
) -> list[str]:
    """testIamPermissions over a raw REST endpoint; return granted permissions.

    REST sibling of the GAPIC and discovery variants above; ``url`` is the full
    ``...:testIamPermissions`` endpoint. Like both, does NOT record evidence -- the
    caller does, keeping scope labelling with the service. A non-200 yields ``[]``.
    """
    status, data = rest_call(
        "POST",
        url,
        token=token,
        body={"permissions": [str(p) for p in permissions]},
        timeout=timeout,
    )
    if status != 200:
        return []
    return [
        str(permission).strip()
        for permission in ((data or {}).get("permissions") or [])
        if str(permission).strip()
    ]


def gapic_test_iam_permissions_with_client(
    *,
    client: Any,
    resource_id: str,
    permissions: Iterable[str],
    api_name: str,
    service_label: str,
    resource_type: str,
    action_dict: Any = None,
    fallback_project: str = "",
) -> list[str]:
    """GAPIC-based testIamPermissions that records evidence.

    Convenience wrapper for resource classes whose GAPIC client exposes
    ``test_iam_permissions`` but which cannot use the base
    ``GcpListResource.test_iam_permissions`` directly (e.g. Dataproc, whose
    client is per-region). The caller supplies the already-resolved ``client``.
    """
    if not permissions or not resource_id:
        return []
    from gcpwn.core.utils.action_recording import record_permissions
    from gcpwn.core.utils.module_helpers import extract_project_id_from_resource
    granted = call_test_iam_permissions(
        client=client,
        resource_name=resource_id,
        permissions=permissions,
        api_name=api_name,
        service_label=service_label,
    )
    if granted:
        project_id = extract_project_id_from_resource(resource_id, fallback_project=fallback_project)
        record_permissions(
            action_dict,
            permissions=granted,
            project_id=project_id,
            resource_type=resource_type,
            resource_label=resource_id,
        )
    return granted


def rest_test_iam_permissions(
    *,
    session: Any,
    resource_id: str,
    permissions: Iterable[str],
    base_url: str,
    api_name: str,
    service_label: str,
    resource_type: str,
    action_dict: Any = None,
    fallback_project: str = "",
) -> list[str]:
    """REST-based testIamPermissions for services whose GAPIC client lacks the method.

    Builds ``{base_url}/{resource_id}:testIamPermissions``, posts the permission
    list, records any granted permissions with ``test_iam_permissions`` provenance,
    and returns the granted list (empty on any error).
    """
    if not permissions or not resource_id:
        return []
    from gcpwn.core.utils.service_runtime import get_bearer_token
    from gcpwn.core.utils.action_recording import record_permissions
    from gcpwn.core.utils.module_helpers import extract_project_id_from_resource
    token = get_bearer_token(session)
    granted = call_rest_test_iam_permissions(
        token=token,
        url=f"{base_url}/{resource_id}:testIamPermissions",
        permissions=permissions,
    )
    if granted:
        project_id = extract_project_id_from_resource(resource_id, fallback_project=fallback_project)
        record_permissions(
            action_dict,
            permissions=granted,
            project_id=project_id,
            resource_type=resource_type,
            resource_label=resource_id,
        )
    return granted


def call_discovery_test_iam_permissions(
    *,
    session: Any,
    discovery_service: Any,
    resource_name: str,
    request_builder: Callable[[Any, str], Any],
    api_name: str,
    service_label: str,
) -> list[str]:
    """testIamPermissions over a googleapiclient DISCOVERY service; return granted perms.

    The discovery sibling of ``call_test_iam_permissions`` (which is for GAPIC clients),
    for services whose testIamPermissions only lives on the discovery API (apigateway,
    bigquery, clouddns, some compute). ``request_builder(discovery_service, resource_name)``
    builds the collection-specific request (e.g. ``svc.gateways().testIamPermissions(...)``);
    this runs ``.execute()``, extracts/strips ``response["permissions"]``, and funnels any
    error through ``handle_discovery_error`` (yielding ``[]``). Does NOT record evidence --
    the caller records the returned permissions with test_iam provenance.
    """
    normalized_resource_name = str(resource_name or "").strip()
    if not normalized_resource_name:
        return []
    try:
        response = request_builder(discovery_service, normalized_resource_name).execute()
        return [
            str(permission).strip()
            for permission in ((response or {}).get("permissions") or [])
            if str(permission).strip()
        ]
    except Exception as exc:
        result = handle_discovery_error(
            session,
            api_name,
            normalized_resource_name,
            exc,
            service_label=service_label,
        )
        return [] if result in (None, "Not Enabled") else list(result or [])
