from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

from gcpwn.core.utils.hierarchy import descendants as _descendants
from gcpwn.core.console import UtilityTools
from gcpwn.core.utils.module_helpers import load_mapping_data, parse_json_value, parse_string_list
from gcpwn.modules.opengraph.utilities.helpers.graph.core_helpers import principal_node_id
from gcpwn.modules.opengraph.utilities.helpers.graph.iam_conditionals import ConditionOption, StatementConditionalsEngine
from gcpwn.modules.opengraph.utilities.helpers.graph.normalization import normalized_token_frozenset
from gcpwn.modules.opengraph.utilities.helpers.graph.iam_bindings_shared_helpers import (
    BindingPlusScopeEntry,
    ScopeResourceIndexes,
    _emit_iam_binding_edges_from_entries,
    canonical_scope_type_for_bindings,
    load_normalized_dangerous_rules_by_family,
    _requirement_permissions,
    _scope_leaf,
    binding_scope_token,
)


DEFAULT_PERMISSION_ROLE_MAP_FILE = "og_permission_to_roles_map.json"
_DANGEROUS_RULES_BY_FAMILY_ARTIFACT = "dangerous_rules_by_family"
_RESULT_STAT_KEYS = (
    "dangerous_edges_emitted",
    "combo_bindings_emitted",
    "bindings_composite_total",
    "bindings_composite_emitted",
    "bindings_total",
    "bindings_emitted",
    "entries_total",
    "rules_total",
)
_DEFAULT_CONDITION_OPTION = ConditionOption(
    option_id="default",
    expression="",
    narrowed_prefixes=[],
    narrowed_equals=[],
    narrowed_services=[],
    narrowed_resource_types=[],
    unresolved=False,
    filter_summary="",
)


# Shared progress helpers (see UtilityTools); aliased so the call sites below
# keep their existing names.
_should_emit_progress = UtilityTools.should_emit_progress


def _print_stage2_progress_inline(
    *,
    processed_members: int,
    total_members: int,
    processed_resources: int,
    total_resources: int,
    processed_binding_records: int,
    total_binding_records: int,
    force: bool = False,
) -> None:
    if total_members <= 0 and total_resources <= 0 and total_binding_records <= 0:
        return
    should_emit = force or any(
        (
            _should_emit_progress(processed_members, total_members),
            _should_emit_progress(processed_resources, total_resources),
            _should_emit_progress(processed_binding_records, total_binding_records),
        )
    )
    if not should_emit:
        return
    message = (
        "[*] Stage 2 progress: "
        f"members {processed_members}/{total_members}, "
        f"resources {processed_resources}/{total_resources}, "
        f"binding_records {processed_binding_records}/{total_binding_records}"
    )
    if sys.stdout.isatty():
        print(f"\r{message}", end="", flush=True)
        if force:
            print("")
        return
    print(message)


@dataclass(frozen=True)
class _ScopedExpansionContext:
    conditional_evaluation: bool
    conditionals: StatementConditionalsEngine
    expand_inheritance: bool
    children_by_parent: dict[str, list[str]]
    scope_type_by_name: dict[str, str]
    scope_display_by_name: dict[str, str]
    project_id_by_scope: dict[str, str]
# Load the static permission->roles mapping that drives role permission expansion.
# This is a required repo mapping; fail fast if the payload is malformed.
def _load_permission_to_roles() -> dict[str, list[str]]:
    payload = load_mapping_data(DEFAULT_PERMISSION_ROLE_MAP_FILE, kind="json")
    if not isinstance(payload, dict):
        raise ValueError(
            f"{DEFAULT_PERMISSION_ROLE_MAP_FILE} must be a JSON object of "
            "permission -> [roles]."
        )
    output: dict[str, list[str]] = {}
    for permission, roles in payload.items():
        if not isinstance(permission, str) or not permission:
            raise ValueError(f"Invalid permission key in {DEFAULT_PERMISSION_ROLE_MAP_FILE}: {permission!r}")
        if not isinstance(roles, list) or any(not isinstance(role, str) or not role for role in roles):
            raise ValueError(
                f"Invalid role list for permission {permission!r} in {DEFAULT_PERMISSION_ROLE_MAP_FILE}"
            )
        output[permission] = roles
    return output


# Compare rule-required permissions against the permission->role map and record
# which rules/permissions are currently unsupported by the local mapping data.
def _binding_rule_permission_map_coverage(
    *,
    permission_to_roles: dict[str, list[str]] | None,
    single_rules: Iterable[dict[str, Any]],
    multi_rules: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    known_permissions = {permission for permission in (permission_to_roles or {}).keys() if permission}
    unsupported_rule_names: set[str] = set()
    unmapped_permissions: set[str] = set()
    unsupported_rules: list[dict[str, Any]] = []

    def _collect_rule(rule: dict[str, Any], *, family: str) -> None:
        required_permissions = sorted({permission for permission in _requirement_permissions(rule) if permission})
        if not required_permissions:
            return
        missing_permissions = [permission for permission in required_permissions if permission not in known_permissions]
        if not missing_permissions:
            return
        rule_name = str(rule.get("name") or "").strip() or str(rule.get("edge_type") or "").strip() or "<unnamed_rule>"
        unsupported_rule_names.add(rule_name)
        unmapped_permissions.update(missing_permissions)
        record = {
            "family": family,
            "rule_name": rule_name,
            "edge_type": str(rule.get("edge_type") or "").strip() or rule_name,
            "missing_permissions": missing_permissions,
            "required_permissions": required_permissions,
        }
        variant_id = str(rule.get("rule_variant_id") or "").strip()
        if variant_id:
            record["rule_variant_id"] = variant_id
        unsupported_rules.append(record)

    for rule in single_rules or ():
        if isinstance(rule, dict):
            _collect_rule(rule, family="single")
    for rule in multi_rules or ():
        if isinstance(rule, dict):
            _collect_rule(rule, family="multi")

    return {
        "known_permission_count": len(known_permissions),
        "unsupported_rule_count": len(unsupported_rules),
        "unsupported_rule_names": sorted(unsupported_rule_names),
        "unmapped_permissions": sorted(unmapped_permissions),
        "unsupported_rules": unsupported_rules,
    }


# Load normalized dangerous-rule families once and cache on context for reuse
# across coverage + base + advanced emit passes.
def _dangerous_rules_by_family(context) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...]]:
    cached = context.get_artifact(_DANGEROUS_RULES_BY_FAMILY_ARTIFACT)
    if isinstance(cached, tuple) and len(cached) == 2:
        return cached
    cats = getattr(getattr(context, "options", None), "edge_categories", None)
    single_rules, multi_rules = load_normalized_dangerous_rules_by_family(categories=cats or None)
    include_all = bool(getattr(getattr(context, "options", None), "include_all", False))
    if not include_all:
        single_rules = tuple(r for r in single_rules if not r.get("include_all_only"))
        multi_rules = tuple(r for r in multi_rules if not r.get("include_all_only"))
    # NOTE: resource-level setIamPolicy edges (sa_token_theft_without_actas=false/"partial":
    # bucket/compute/KMS/cloud-run) are NOT filtered here. They can't reach the attached SA
    # without actAs so they are hidden from the default graph, but that filtering happens
    # post-build by edge KIND (process_og, using load_resource_iam_edge_types). We must NOT
    # drop the rules at the source: owner/editor ROLE_OWNER/ROLE_EDITOR fan-out to those same
    # resources piggybacks on these rules' resource targeting, so dropping the rule would also
    # drop legitimate owner/editor edges to those resources.
    rules = (single_rules, multi_rules)
    context.set_artifact(_DANGEROUS_RULES_BY_FAMILY_ARTIFACT, rules)
    return rules


# Produce a short stable hash for IAM condition payloads so binding node IDs
# remain deterministic for conditioned vs non-conditioned variants.
def _condition_hash(condition: Any) -> str:
    if not condition:
        return ""
    if isinstance(condition, dict):
        expression = str(condition.get("expression") or "").strip()
        if expression:
            return hashlib.sha1(expression.encode("utf-8"), usedforsecurity=False).hexdigest()[:10]
        payload = json.dumps(condition, sort_keys=True, ensure_ascii=False)
    else:
        payload = str(condition)
    if not payload:
        return ""
    return hashlib.sha1(payload.encode("utf-8"), usedforsecurity=False).hexdigest()[:10]


# Build a deterministic IAM-binding node ID from role + effective scope (+source
# scope and condition hash when needed to avoid accidental node collapse).
def _binding_composite_id(
    *,
    role_name: str,
    attached_scope_token: str,
    source_scope_token: str = "",
    condition_hash: str,
) -> str:
    binding_composite_id = f"iambinding:{role_name}@{attached_scope_token}"
    # Keep inherited fan-out rows distinct from direct rows at the same effective
    # scope so direct + inherited bindings do not collapse into a single binding node.
    if source_scope_token and source_scope_token != attached_scope_token:
        binding_composite_id = f"{binding_composite_id}#src:{source_scope_token}"
    if condition_hash:
        binding_composite_id = f"{binding_composite_id}#cond:{condition_hash}"
    return binding_composite_id


# Return all descendant scopes of a root scope using a breadth-first traversal.
# Used for org/folder inheritance fan-out.
# Invert permission->roles mapping into role->permissions for quick role lookup
# during binding expansion.
def _invert_permission_to_roles(permission_to_roles: dict[str, list[str]] | None) -> dict[str, set[str]]:
    output: dict[str, set[str]] = defaultdict(set)
    for permission, roles in (permission_to_roles or {}).items():
        for role in roles:
            output[role].add(permission)
    return output


_CF_BUILD_SA_REQUIRED_PERMS: frozenset[str] = frozenset({
    "artifactregistry.repositories.downloadArtifacts",
    "artifactregistry.repositories.uploadArtifacts",
    "logging.logEntries.create",
})

# Predefined roles known to include all 3 CF build SA minimum permissions.
# These also carry project-level storage access, satisfying the CF gen2 staging
# bucket requirement without a separate bucket-level grant.
_CF_BUILD_SA_PREDEFINED_SUFFICIENT_ROLES: frozenset[str] = frozenset({
    "roles/owner",
    "roles/editor",
    "roles/cloudbuild.builds.builder",
})

# CF gen2 always stages source into gcf-v2-sources-{project_number}-{region} before
# passing it to Cloud Build. The build SA needs storage.objects.get on that bucket.
_CF_V2_STAGING_BUCKET_PREFIX: str = "gcf-v2-sources-"
_STORAGE_OBJECT_GET_PERM: str = "storage.objects.get"
# Predefined bucket-level roles that grant storage.objects.get.
_BUCKET_LEVEL_STORAGE_READ_ROLES: frozenset[str] = frozenset({
    "roles/storage.objectViewer",
    "roles/storage.objectUser",
    "roles/storage.objectAdmin",
    "roles/storage.admin",
    "roles/storage.legacyObjectReader",
    "roles/owner",
    "roles/editor",
})


# IM service agent pattern: service-{PROJECT_NUM}@gcp-sa-config.iam.gserviceaccount.com
_IM_SERVICE_AGENT_RE = re.compile(
    r"(?:serviceAccount:)?service-\d+@gcp-sa-config\.iam\.gserviceaccount\.com$",
    re.IGNORECASE,
)
# Predefined roles that include iam.serviceAccounts.actAs.
_IM_SA_ACTABLE_ROLES: frozenset[str] = frozenset({
    "roles/iam.serviceAccountUser",
    "roles/owner",
    "roles/editor",
})


def _compute_im_service_agent_actas_emails(
    raw_allow_bindings: Iterable[dict[str, Any]] | None,
) -> frozenset[str]:
    """Return SA email set where the IM service agent (gcp-sa-config) can act as.

    Two grant paths:
    - SA-level binding: member matching the gcp-sa-config pattern has an actAs role
      on the specific service account (resource_type == "service-account").
    - Project/folder/org-level broad role (owner/editor): expands to all SAs in
      that project whose IAM policy rows were observed in the same scan.
    """
    im_sa_direct: set[str] = set()       # SA emails with direct SA-level grant
    im_project_broad: set[str] = set()   # project_ids with broad project-level grant
    sa_emails_by_project: dict[str, set[str]] = {}  # project_id -> known SA emails

    for row in raw_allow_bindings or []:
        resource_type = str(row.get("resource_type") or "").strip()
        resource_name = str(row.get("resource_name") or "").strip()
        project_id = str(row.get("project_id") or "").strip()
        if not resource_name:
            continue

        # Build a project → SA email index so project-level grants can be expanded.
        if resource_type == "service-account" and project_id:
            sa_emails_by_project.setdefault(project_id, set()).add(resource_name)

        policy = parse_json_value(row.get("policy") or row.get("policy_json"), default=None)
        if not isinstance(policy, dict):
            continue
        for binding in (policy.get("bindings") or []):
            role = str(binding.get("role") or "").strip()
            if role not in _IM_SA_ACTABLE_ROLES:
                continue
            if not any(_IM_SERVICE_AGENT_RE.search(str(m or "")) for m in (binding.get("members") or [])):
                continue
            if resource_type == "service-account":
                im_sa_direct.add(resource_name)
            elif resource_type in ("project", "folder", "organization") and project_id:
                im_project_broad.add(project_id)

    # Expand project-level grants to all SA emails observed for those projects.
    for pid in im_project_broad:
        im_sa_direct.update(sa_emails_by_project.get(pid, ()))

    return frozenset(im_sa_direct)


def _compute_cf_build_capable_emails(
    raw_allow_bindings: Iterable[dict[str, Any]] | None,
    custom_role_perms: dict[str, set[str]],
) -> tuple[frozenset[str], frozenset[str]]:
    """Return (v1_capable, v2_capable) SA email sets.

    v1_capable: SA has the 3 minimum CF build SA permissions (AR + logging).
    v2_capable: SA has the 3 minimum perms AND storage.objects.get coverage for the
        gcf-v2-sources-* staging bucket — either via a predefined sufficient role
        (which carries project-level storage access) or via an explicit
        storage-read role/perm on the gcf-v2-sources-* bucket.

    Checks predefined sufficient roles statically and custom roles via their
    included_permissions. Both ``policy`` and ``policy_json`` keys are accepted.
    """
    perms_by_email: dict[str, set[str]] = {}
    has_v2_storage_access: set[str] = set()

    for row in raw_allow_bindings or []:
        resource_name = str(row.get("resource_name") or "").strip()
        resource_type = str(row.get("resource_type") or "").strip()
        is_gcf_sources_bucket = (
            resource_type == "bucket" and _CF_V2_STAGING_BUCKET_PREFIX in resource_name
        )
        is_project_or_broader = resource_type in ("project", "folder", "organization")

        # Both the enumerated DB (iam_allow_policies) and the CAI file path store the
        # raw allow-policy JSON under the key "policy". (The legacy "policy_json" key is
        # kept only as a defensive fallback.) Reading "policy_json" alone silently matched
        # nothing, leaving every SA non-build-capable and CREATE_AND_INVOKE_CLOUDFUNCTION_V1_AS_SA
        # unable to fire.
        policy_raw = row.get("policy") or row.get("policy_json")
        policy = parse_json_value(policy_raw, default=None)
        if not isinstance(policy, dict):
            continue
        for binding in (policy.get("bindings") or []):
            role = str(binding.get("role") or "").strip()
            if not role:
                continue
            role_perms: set[str] | None = None
            if role in _CF_BUILD_SA_PREDEFINED_SUFFICIENT_ROLES and is_project_or_broader:
                # Only meaningful at project/folder/org scope — basic roles on individual
                # resources (e.g. roles/owner on a KMS key) do not grant AR/logging perms.
                role_perms = set(_CF_BUILD_SA_REQUIRED_PERMS)
            elif role in custom_role_perms:
                role_perms = custom_role_perms[role]

            # Determine if this binding satisfies the V2 staging bucket requirement.
            # Bucket-level: standard storage-read roles or any custom role with the perm.
            # Project-or-broader: predefined build/storage roles that include storage
            # access (inherits to all project buckets) or custom role with storage.objects.get.
            role_gives_v2_storage = False
            if is_gcf_sources_bucket:
                if role in _BUCKET_LEVEL_STORAGE_READ_ROLES:
                    role_gives_v2_storage = True
                elif role_perms and _STORAGE_OBJECT_GET_PERM in role_perms:
                    role_gives_v2_storage = True
            elif is_project_or_broader:
                if role in _CF_BUILD_SA_PREDEFINED_SUFFICIENT_ROLES or role in _BUCKET_LEVEL_STORAGE_READ_ROLES:
                    role_gives_v2_storage = True
                elif role_perms and _STORAGE_OBJECT_GET_PERM in role_perms:
                    role_gives_v2_storage = True

            if not role_perms and not role_gives_v2_storage:
                continue
            for member in (binding.get("members") or []):
                member_str = str(member or "").strip()
                if not member_str.startswith("serviceAccount:"):
                    continue
                email = member_str[len("serviceAccount:"):]
                if not email:
                    continue
                if role_perms:
                    perms_by_email.setdefault(email, set()).update(role_perms)
                if role_gives_v2_storage:
                    has_v2_storage_access.add(email)

    v1_capable = frozenset(
        email
        for email, perms in perms_by_email.items()
        if _CF_BUILD_SA_REQUIRED_PERMS.issubset(perms)
    )
    v2_capable = frozenset(
        email for email in v1_capable if email in has_v2_storage_access
    )
    return v1_capable, v2_capable


# Parse custom role rows into role->permissions so custom roles merge cleanly
# with predefined mapping data.
def _custom_role_permissions(iam_roles_rows: Iterable[dict[str, Any]] | None) -> dict[str, set[str]]:
    output: dict[str, set[str]] = {}
    for row in iam_roles_rows or []:
        name = str(row.get("name") or "").strip()
        if not name:
            continue
        permissions = set(parse_string_list(row.get("included_permissions"), fallback_to_single=True))
        if permissions:
            output[name] = permissions
    return output


# Build and cache reusable scope/resource indexes used by downstream IAM stages.
# This stitches hierarchy data with observed IAM resources and compute runtime
# state so selector expansion has a complete target set.
def build_scope_and_resource_indexes(
    *,
    hierarchy_data: dict[str, Any] | None,
    flattened_member_rows: Iterable[dict[str, Any]] | None = None,
    cloudcompute_instances_rows: Iterable[dict[str, Any]] | None = None,
    cloudcompute_projects_rows: Iterable[dict[str, Any]] | None = None,
    service_account_rows: Iterable[dict[str, Any]] | None = None,
    cloudfunctions_functions_rows: Iterable[dict[str, Any]] | None = None,
    secretsmanager_secrets_rows: Iterable[dict[str, Any]] | None = None,
    cloudrun_services_rows: Iterable[dict[str, Any]] | None = None,
    cloudrun_jobs_rows: Iterable[dict[str, Any]] | None = None,
    gke_clusters_rows: Iterable[dict[str, Any]] | None = None,
    gke_node_pools_rows: Iterable[dict[str, Any]] | None = None,
    gkehub_memberships_rows: Iterable[dict[str, Any]] | None = None,
    cloudcomposer_environments_rows: Iterable[dict[str, Any]] | None = None,
    raw_allow_bindings_rows: Iterable[dict[str, Any]] | None = None,
    iam_custom_roles_rows: Iterable[dict[str, Any]] | None = None,
    cloudrun_worker_pools_rows: Iterable[dict[str, Any]] | None = None,
    cloudrun_job_executions_rows: Iterable[dict[str, Any]] | None = None,
    cloudscheduler_jobs_rows: Iterable[dict[str, Any]] | None = None,
) -> ScopeResourceIndexes:
    """Build reusable scope/resource indexes from hierarchy + flattened IAM member rows.

    ``service_account_rows`` (and, like compute instances, other enumerated inventories)
    seed the resource index so multi-permission combo rules that select a target by
    resource type -- e.g. the ``iam.serviceAccounts.actAs`` target of a "create X as SA"
    combo -- can find every enumerated service account, not only the ones that happen to
    have their OWN allow-policy binding. Without this, such combos silently never fire.
    """
    hierarchy = hierarchy_data or {}
    scope_project_by_name = hierarchy["scope_project_by_name"] if hierarchy else {}
    scope_display_by_name = hierarchy["scope_display_by_name"] if hierarchy else {}
    scope_type_by_name = hierarchy["scope_type_by_name"] if hierarchy else {}
    known_project_ids = set(hierarchy["known_project_ids"]) if hierarchy else set()
    project_id_by_scope_name: dict[str, str] = {}
    project_scope_by_project_id: dict[str, str] = {}

    # Precompute which SA emails have the minimum CF build SA permissions so we
    # can tag their resource entries with is_cf_build_capable / is_cf_v2_build_capable
    # for edge filtering.
    _custom_role_perms = _custom_role_permissions(iam_custom_roles_rows)
    _cf_build_capable, _cf_v2_build_capable = _compute_cf_build_capable_emails(
        raw_allow_bindings_rows, _custom_role_perms
    )
    _im_sa_capable = _compute_im_service_agent_actas_emails(raw_allow_bindings_rows)

    for scope_name, scope_type in scope_type_by_name.items():
        token = str(scope_name or "").strip()
        if not token or canonical_scope_type_for_bindings(str(scope_type or ""), token) != "project":
            continue
        project_id = str(scope_project_by_name.get(token) or "").strip() or _scope_leaf(token)
        if not project_id:
            continue
        known_project_ids.add(project_id)
        project_id_by_scope_name[token] = project_id
        project_scope_by_project_id[project_id] = token

    allow_resources: list[dict[str, str]] = []
    seen_resources: set[tuple[str, str, str]] = set()
    for row in flattened_member_rows or []:
        resource_name = str(row.get("name") or "").strip()
        if not resource_name:
            continue
        resource_type = canonical_scope_type_for_bindings(str(row.get("type") or "").strip(), resource_name)
        resolved_project_id = str(row.get("project_id") or "").strip()
        if resource_type == "project":
            resolved_project_id = (
                resolved_project_id or project_id_by_scope_name.get(resource_name, "") or _scope_leaf(resource_name)
            )
            if resolved_project_id:
                known_project_ids.add(resolved_project_id)
                project_scope_by_project_id.setdefault(resolved_project_id, resource_name)
                project_id_by_scope_name.setdefault(resource_name, resolved_project_id)
        resource_key_tuple = (resource_name, resource_type, resolved_project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        member_entry: dict[str, Any] = {
            "resource_name": resource_name,
            "resource_type": resource_type,
            "display_name": str(row.get("display_name") or "").strip()
            or str(scope_display_by_name.get(resource_name) or ""),
            "project_id": resolved_project_id,
        }
        # _cf_build_capable contains bare emails; resource_name from iam_allow_policies
        # rows is a full path (projects/.../serviceAccounts/email@...). Extract the email
        # component so the membership check works for both path forms.
        _sa_email_key = resource_name.rsplit("/", 1)[-1] if "/" in resource_name else resource_name
        if resource_type == "service-account" and _sa_email_key in _cf_build_capable:
            member_entry["is_cf_build_capable"] = True
        if resource_type == "service-account" and _sa_email_key in _cf_v2_build_capable:
            member_entry["is_cf_v2_build_capable"] = True
        if resource_type == "service-account" and resource_name in _im_sa_capable:
            member_entry["is_im_sa_capable"] = True
        allow_resources.append(member_entry)

    # Index of resource_name -> list[SA email] so via=resource combo rules can find
    # the resource's own attached SA for the terminal ActAsServiceAccount edge.
    resource_sa_by_name: dict[str, list[str]] = {}

    # Enrich compute instance resources with runtime status from cached
    # cloudcompute_instances rows so rule selectors can reason about
    # start/reset viability by instance state.
    # Also ensure compute instances exist as selector targets even when
    # no per-instance IAM policy rows were cached.
    compute_status_by_resource_name: dict[str, str] = {}
    for row in cloudcompute_instances_rows or []:
        project_id = str(row.get("project_id") or "").strip()
        instance_name = str(row.get("name") or "").strip()
        zone = str(row.get("zone") or "").strip()
        if "/" in zone:
            zone = _scope_leaf(zone)
        status = str(row.get("status") or row.get("state") or "").strip().upper()
        if status:
            if project_id and instance_name and zone:
                full_name = f"projects/{project_id}/zones/{zone}/instances/{instance_name}"
                compute_status_by_resource_name[full_name] = status
            if instance_name:
                compute_status_by_resource_name.setdefault(instance_name, status)

        if not (project_id and instance_name):
            continue
        resource_name = f"projects/{project_id}/zones/{zone}/instances/{instance_name}" if zone else instance_name
        # Extract SA emails for this compute instance.
        _sa_candidates: list[Any] = []
        _sa_candidates.append(parse_json_value(row.get("service_accounts"), default=None))
        _raw_json = parse_json_value(row.get("raw_json"), default=None)
        if isinstance(_raw_json, dict):
            _sa_candidates.append(_raw_json.get("service_accounts"))
        _sa_emails: list[str] = []
        for _candidate in _sa_candidates:
            if not isinstance(_candidate, list):
                continue
            for _item in _candidate:
                if isinstance(_item, str):
                    _email = _item.strip().lower()
                    if "@" in _email and _email not in _sa_emails:
                        _sa_emails.append(_email)
                elif isinstance(_item, dict):
                    _email = str(_item.get("email") or "").strip().lower()
                    if "@" in _email and _email not in _sa_emails:
                        _sa_emails.append(_email)
        if _sa_emails:
            resource_sa_by_name[resource_name] = _sa_emails
        resource_key_tuple = (resource_name, "computeinstance", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": resource_name,
                "resource_type": "computeinstance",
                "display_name": instance_name,
                "project_id": project_id,
            }
        )

    for resource in allow_resources:
        if str(resource.get("resource_type") or "").strip().lower() != "computeinstance":
            continue
        resource_name = str(resource.get("resource_name") or "").strip()
        if not resource_name:
            continue
        status = compute_status_by_resource_name.get(resource_name)
        if not status and "/" in resource_name:
            status = compute_status_by_resource_name.get(_scope_leaf(resource_name))
        if status:
            resource["status"] = status

    # Ensure every ENUMERATED service account is a selectable combo target (resource_type
    # "service-account", keyed by email like allow-policy SA rows) even when the SA has no
    # IAM policy of its own -- otherwise actAs-target combos never fire against it.
    for row in service_account_rows or []:
        email = str(row.get("email") or "").strip()
        if not email:
            name = str(row.get("name") or "").strip()
            email = _scope_leaf(name) if name else ""
        if not email:
            continue
        project_id = str(row.get("project_id") or "").strip()
        resource_key_tuple = (email, "service-account", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        entry: dict[str, Any] = {
            "resource_name": email,
            "resource_type": "service-account",
            "display_name": email,
            "project_id": project_id,
        }
        if email in _cf_build_capable:
            entry["is_cf_build_capable"] = True
        if email in _cf_v2_build_capable:
            entry["is_cf_v2_build_capable"] = True
        allow_resources.append(entry)

    # Ensure enumerated Cloud Functions appear as selectable targets for
    # CAN_MODIFY_CLOUD_RUN_FUNCTION_IAM even when the function's IAM policy is empty.
    for row in cloudfunctions_functions_rows or []:
        fn_name = str(row.get("name") or "").strip()
        if not fn_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        display_name = _scope_leaf(fn_name)
        # Extract the SA email for this Cloud Function.
        _fn_email = str(row.get("service_account_email") or "").strip().lower()
        if not _fn_email:
            _fn_sc = parse_json_value(row.get("service_config"), default=None)
            _fn_bc = parse_json_value(row.get("build_config"), default=None)
            _fn_rj = parse_json_value(row.get("raw_json"), default=None)
            if isinstance(_fn_sc, dict):
                _fn_email = str(_fn_sc.get("service_account_email") or "").strip().lower()
            if not _fn_email and isinstance(_fn_bc, dict):
                _fn_email = str(_fn_bc.get("service_account_email") or "").strip().lower()
            if not _fn_email and isinstance(_fn_rj, dict):
                _fn_sc2 = _fn_rj.get("service_config")
                _fn_bc2 = _fn_rj.get("build_config")
                if isinstance(_fn_sc2, dict):
                    _fn_email = str(_fn_sc2.get("service_account_email") or "").strip().lower()
                if not _fn_email and isinstance(_fn_bc2, dict):
                    _fn_email = str(_fn_bc2.get("service_account_email") or "").strip().lower()
        if "@" in _fn_email:
            resource_sa_by_name[fn_name] = [_fn_email]
        resource_key_tuple = (fn_name, "cloudfunction", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": fn_name,
                "resource_type": "cloudfunction",
                "display_name": display_name,
                "project_id": project_id,
            }
        )

    # Ensure enumerated Secret Manager secrets appear as selectable targets for
    # CAN_MODIFY_SECRET_MANAGER_SECRET_IAM and CAN_READ_SECRET_DATA even when the
    # secret's IAM policy is empty (no bindings fetched).
    for row in secretsmanager_secrets_rows or []:
        secret_name = str(row.get("name") or "").strip()
        if not secret_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        display_name = _scope_leaf(secret_name)
        resource_key_tuple = (secret_name, "secrets", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": secret_name,
                "resource_type": "secrets",
                "display_name": display_name,
                "project_id": project_id,
            }
        )

    # Ensure enumerated Cloud Run services/jobs appear as selectable targets for
    # UPDATE_CLOUDRUN_SERVICE_IMAGE_AS_SA / UPDATE_CLOUDRUN_JOB_AS_SA (via: "resource").
    for row in cloudrun_services_rows or []:
        svc_name = str(row.get("name") or "").strip()
        if not svc_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        # Extract the SA email for this Cloud Run service.
        _svc_rj = parse_json_value(row.get("raw_json"), default=None)
        _svc_email = ""
        if isinstance(_svc_rj, dict):
            _svc_email = str(_svc_rj.get("template_service_account") or "").strip().lower()
            if not _svc_email:
                _svc_tmpl = _svc_rj.get("template")
                if isinstance(_svc_tmpl, dict):
                    _svc_email = str(_svc_tmpl.get("service_account") or "").strip().lower()
        if "@" in _svc_email:
            resource_sa_by_name[svc_name] = [_svc_email]
        resource_key_tuple = (svc_name, "cloudrunservice", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": svc_name,
                "resource_type": "cloudrunservice",
                "display_name": _scope_leaf(svc_name),
                "project_id": project_id,
            }
        )

    # Pre-build a set of job names that have at least one actively running execution.
    # Used to tag has_active_execution on cloudrunjob nodes, which gates SSH_CLOUDRUN_JOB_AS_SA.
    jobs_with_active_execution: set[str] = set()
    for exec_row in cloudrun_job_executions_rows or []:
        try:
            if int(exec_row.get("running_count") or 0) > 0:
                jobs_with_active_execution.add(str(exec_row.get("job_name") or "").strip())
        except (ValueError, TypeError):
            pass

    for row in cloudrun_jobs_rows or []:
        job_name = str(row.get("name") or "").strip()
        if not job_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        # Extract the SA email for this Cloud Run job.
        _job_rj = parse_json_value(row.get("raw_json"), default=None)
        _job_email = ""
        if isinstance(_job_rj, dict):
            _job_tmpl = _job_rj.get("template")
            if isinstance(_job_tmpl, dict):
                _job_inner = _job_tmpl.get("template")
                if isinstance(_job_inner, dict):
                    _job_email = str(_job_inner.get("service_account") or "").strip().lower()
        if "@" in _job_email:
            resource_sa_by_name[job_name] = [_job_email]
        resource_key_tuple = (job_name, "cloudrunjob", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": job_name,
                "resource_type": "cloudrunjob",
                "display_name": _scope_leaf(job_name),
                "project_id": project_id,
                "has_active_execution": job_name in jobs_with_active_execution,
            }
        )

    for row in cloudrun_worker_pools_rows or []:
        pool_name = str(row.get("name") or "").strip()
        if not pool_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        pool_sa = str(row.get("service_account") or "").strip().lower()
        if "@" in pool_sa:
            resource_sa_by_name[pool_name] = [pool_sa]
        resource_key_tuple = (pool_name, "cloudrunworkerpool", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": pool_name,
                "resource_type": "cloudrunworkerpool",
                "display_name": _scope_leaf(pool_name),
                "project_id": project_id,
            }
        )

    # Pre-build a set of cluster names that have at least one node pool with an SA attached.
    # Used to populate has_node_sa on each k8scluster resource entry, which drives
    # require_node_sa filtering in edge rules like IMPERSONATE_SYSTEM_MASTERS_GROUP.
    clusters_with_node_sa: set[str] = set()
    for np_row in gke_node_pools_rows or []:
        sa = str(np_row.get("config_service_account") or "").strip()
        cluster = str(np_row.get("cluster_name") or "").strip()
        if sa and cluster:
            clusters_with_node_sa.add(cluster)

    # Seed enumerated GKE clusters as "k8scluster" targets for CREATE_GKE_POD_STEAL_NODE_SA,
    # IMPERSONATE_SYSTEM_MASTERS_GROUP, and similar PE rules.
    for row in gke_clusters_rows or []:
        cluster_name = str(row.get("name") or "").strip()
        if not cluster_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        resource_key_tuple = (cluster_name, "k8scluster", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": cluster_name,
                "resource_type": "k8scluster",
                "display_name": str(row.get("cluster_id") or _scope_leaf(cluster_name)),
                "project_id": project_id,
                "status": str(row.get("status") or "").strip().upper(),
                "resourcedata": {
                    "has_node_sa": cluster_name in clusters_with_node_sa,
                    "has_workload_pool": bool(str(row.get("workload_pool") or "").strip()),
                    "is_autopilot": bool(row.get("is_autopilot")),
                },
            }
        )

    # Seed enumerated GKEHub memberships as "fleetmembership" targets for
    # CREATE_RESOURCE_VIA_FLEET_GATEWAY, MODIFY_FLEET_CLUSTER_RESOURCE_PUT, and
    # MODIFY_FLEET_CLUSTER_RESOURCE_PATCH PE rules.
    for row in gkehub_memberships_rows or []:
        membership_name = str(row.get("name") or "").strip()
        if not membership_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        resource_key_tuple = (membership_name, "fleetmembership", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": membership_name,
                "resource_type": "fleetmembership",
                "display_name": str(row.get("membership_id") or _scope_leaf(membership_name)),
                "project_id": project_id,
                "status": str(row.get("state") or "").strip().upper(),
            }
        )

    # Seed enumerated Cloud Composer environments as "composerenv" targets for
    # UPDATE_COMPOSER_ENV_AS_SA and EXEC_COMPOSER_ENV_AS_SA PE rules.
    for row in cloudcomposer_environments_rows or []:
        env_name = str(row.get("name") or "").strip()
        if not env_name:
            continue
        # Extract project_id from resource name: projects/{project_id}/locations/...
        project_id = str(row.get("project_id") or "").strip()
        if not project_id and "/" in env_name:
            parts = env_name.split("/")
            if len(parts) >= 2 and parts[0] == "projects":
                project_id = parts[1]
        if not project_id:
            continue
        resource_key_tuple = (env_name, "composerenv", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": env_name,
                "resource_type": "composerenv",
                "display_name": str(row.get("environment_id") or _scope_leaf(env_name)),
                "project_id": project_id,
                "status": str(row.get("state") or "").strip().upper(),
            }
        )

    # Seed enumerated Cloud Scheduler jobs as "cloudschedulerjob" targets for
    # UPDATE_SCHEDULER_JOB_AS_SA (requires_resource_exists: true).  Without this
    # the hop's resource_types selector has no candidates and the existence check
    # is bypassed, emitting the edge even when no scheduler jobs exist.
    for row in cloudscheduler_jobs_rows or []:
        job_name = str(row.get("name") or "").strip()
        if not job_name:
            continue
        project_id = str(row.get("project_id") or "").strip()
        if not project_id:
            continue
        _job_sa = str(row.get("target_sa_email") or "").strip().lower()
        if "@" in _job_sa:
            resource_sa_by_name[job_name] = [_job_sa]
        resource_key_tuple = (job_name, "cloudschedulerjob", project_id)
        if resource_key_tuple in seen_resources:
            continue
        seen_resources.add(resource_key_tuple)
        allow_resources.append(
            {
                "resource_name": job_name,
                "resource_type": "cloudschedulerjob",
                "display_name": _scope_leaf(job_name),
                "project_id": project_id,
            }
        )

    allow_resources_by_project: dict[str, list[dict[str, str]]] = defaultdict(list)
    allow_resources_by_project_type: dict[str, dict[str, list[dict[str, str]]]] = defaultdict(lambda: defaultdict(list))
    for resource in allow_resources:
        project_key = str(resource.get("project_id") or "").strip()
        if not project_key:
            continue
        resource_type = str(resource.get("resource_type") or "").strip().lower()
        allow_resources_by_project[project_key].append(resource)
        if resource_type:
            allow_resources_by_project_type[project_key][resource_type].append(resource)

    project_oslogin_by_project_id: dict[str, bool | None] = {}
    for row in cloudcompute_projects_rows or []:
        pid = str(row.get("project_id") or "").strip()
        if not pid:
            continue
        flag = row.get("metadata_enable_os_login")
        if flag is True or flag == 1:
            project_oslogin_by_project_id[pid] = True
        elif flag is False or flag == 0:
            project_oslogin_by_project_id[pid] = False
        else:
            project_oslogin_by_project_id.setdefault(pid, None)

    return ScopeResourceIndexes(
        project_scope_by_project_id=project_scope_by_project_id,
        project_id_by_scope_name=project_id_by_scope_name,
        known_project_ids=known_project_ids,
        allow_resources=allow_resources,
        allow_resources_by_project={k: list(v) for k, v in allow_resources_by_project.items()},
        allow_resources_by_project_type={
            project_id: {resource_type: list(resources) for resource_type, resources in type_map.items()}
            for project_id, type_map in allow_resources_by_project_type.items()
        },
        resource_sa_by_name=resource_sa_by_name,
        project_oslogin_by_project_id=project_oslogin_by_project_id,
    )


# Build a consistent stats payload for base/advanced IAM dangerous-edge passes.
def _result_payload(
    *,
    before_nodes: int,
    before_edges: int,
    binding_result: dict[str, object],
    defaults: dict[str, object] | None = None,
) -> dict[str, object]:
    defaults = dict(defaults or {})
    after_nodes, after_edges = binding_result.get("_counts", (before_nodes, before_edges))
    payload: dict[str, object] = {
        **defaults,
        "dangerous_rule_mode": str(binding_result.get("dangerous_rule_mode") or defaults.get("dangerous_rule_mode") or ""),
        "nodes_added": max(0, after_nodes - before_nodes),
        "edges_added": max(0, after_edges - before_edges),
        "total_nodes": after_nodes,
        "total_edges": after_edges,
    }
    payload.update(
        {
            key: int(binding_result.get(key, defaults.get(key, 0)))
            for key in _RESULT_STAT_KEYS
        }
    )
    return payload


def _emit_binding_pass(
    context,
    *,
    rules: tuple[dict[str, Any], ...],
    include_all: bool,
    pass_name: str,
    artifact_prefix: str,
    defaults: dict[str, object] | None = None,
) -> dict[str, object]:
    before_nodes, before_edges = context.counts()
    resolved_entries = context.get_artifact("resolved_bindings_composite")
    binding_result = dict(
        _emit_iam_binding_edges_from_entries(
            context,
            entries=resolved_entries if isinstance(resolved_entries, list) else [],
            include_all=include_all,
            dangerous_rules=rules,
            pass_name=pass_name,
        )
    )
    context.set_artifact(f"{artifact_prefix}_state", binding_result.get("aggregation") or {})
    context.set_artifact(f"{artifact_prefix}_runtime", binding_result.get("runtime") or {})
    after_nodes, after_edges = context.counts()
    binding_result["_counts"] = (after_nodes, after_edges)
    return _result_payload(
        before_nodes=before_nodes,
        before_edges=before_edges,
        binding_result=binding_result,
        defaults=defaults,
    )


# Emit single-permission IAM dangerous-rule edges from resolved binding entries.
def build_iam_bindings_single_permissions(context) -> dict[str, object]:
    unsupported_rule_names = {
        rule_name
        for rule_name in (context.get_artifact("binding_unsupported_rule_names") or [])
        if rule_name
    }
    single_rules, _multi_rules = _dangerous_rules_by_family(context)
    rules = tuple(rule for rule in single_rules if rule.get("name") not in unsupported_rule_names)

    return _emit_binding_pass(
        context,
        rules=rules,
        include_all=bool(context.options.include_all),
        pass_name="base",
        artifact_prefix="iam_bindings_base",
        defaults={
            "include_all": bool(context.options.include_all),
            "expand_inheritance": bool(context.options.expand_inheritance),
            "conditional_evaluation": bool(context.options.conditional_evaluation),
            "dangerous_rule_mode": "base",
        },
    )


# Emit multi-permission/combo IAM dangerous-rule edges from resolved entries.
def build_iam_bindings_multi_permission_graph(context) -> dict[str, object]:
    before_nodes, before_edges = context.counts()
    base_state_present = bool(context.get_artifact("iam_bindings_base_state"))
    resolved_entries = context.get_artifact("resolved_bindings_composite")
    reused_base_entries = isinstance(resolved_entries, list) and bool(resolved_entries)

    unsupported_rule_names = {
        rule_name
        for rule_name in (context.get_artifact("binding_unsupported_rule_names") or [])
        if rule_name
    }
    _single_rules, multi_rules = _dangerous_rules_by_family(context)
    rules = tuple(rule for rule in multi_rules if rule.get("name") not in unsupported_rule_names)
    if not rules:
        return _result_payload(
            before_nodes=before_nodes,
            before_edges=before_edges,
            binding_result={"dangerous_rule_mode": "advanced", "_counts": (before_nodes, before_edges)},
            defaults={
                "base_state_present": base_state_present,
                "reused_base_entries": reused_base_entries,
            },
        )

    return _emit_binding_pass(
        context,
        rules=rules,
        include_all=False,
        pass_name="advanced",
        artifact_prefix="iam_bindings_advanced",
        defaults={
            "dangerous_rule_mode": "advanced",
            "base_state_present": base_state_present,
            "reused_base_entries": reused_base_entries,
        },
    )


# Expand one logical binding into concrete BindingPlusScopeEntry rows.
# Fan-out dimensions:
# - inheritance: org/folder grants can apply to descendant scopes
# - conditions: one condition can evaluate into multiple narrowed options
#
# For each resulting effective scope + condition option, emit one entry with
# source/effective scope metadata and condition selector metadata.
#
# Mini example (no inheritance, no condition fan-out):
# Input:
# - role_token="roles/storage.objectViewer"
# - attached_scope="projects/123456789012"
# - attached_type="project"
# - effective_scopes => ["projects/123456789012"]
# - option_list => [default]
#
# Output appended to `entries` (count = 1):
# - BindingPlusScopeEntry(
#     role_name="roles/storage.objectViewer",
#     attached_scope_name="projects/123456789012",
#     effective_scope_name="projects/123456789012",
#     inherited=False,
#     condition_option_id="default",
#     ...
#   )
#
# Mini example (folder inheritance + 2 condition options):
# Input:
# - attached_scope="folders/456789012345"
# - attached_type="folder"
# - descendants => ["projects/a", "projects/b"]
# - option_list => ["opt_1", "opt_2"]
#
# Output appended to `entries` (count = 6):
# - 3 scopes (folder + 2 descendant projects) x 2 options
# - Each row gets a unique binding_composite_id suffix when needed and
#   carries the specific condition option metadata for that row.
def _append_scoped_binding_entries(
    *,
    entries: list[BindingPlusScopeEntry],
    common_entry_fields: dict[str, Any],
    binding_ctx: dict[str, Any],
    expansion: _ScopedExpansionContext,
) -> None:
    attached_scope = binding_ctx["attached_scope"]
    attached_type = binding_ctx["attached_type"]
    role_token = binding_ctx["role_token"]
    project_id = binding_ctx["project_id"]
    cond_hash = binding_ctx["cond_hash"]
    attached_scope_ref = binding_ctx["attached_scope_ref"]
    source_scope_display = binding_ctx["source_scope_display"]
    condition_dict = binding_ctx["condition_dict"]
    condition_expr_raw = str(condition_dict.get("expression") or "").strip() if isinstance(condition_dict, dict) else ""

    effective_scopes = [attached_scope]
    if expansion.expand_inheritance and attached_type in {"org", "folder"}:
        effective_scopes.extend(_descendants(expansion.children_by_parent, attached_scope))

    option_list: list[ConditionOption] = (
        expansion.conditionals.evaluate_options(condition_dict)
        if expansion.conditional_evaluation
        else [_DEFAULT_CONDITION_OPTION]
    )
    static_entry_fields = {
        "source_scope_name": attached_scope,
        "source_scope_type": attached_type,
        "source_scope_display": source_scope_display,
        "source": "iam_allow_policies",
        "condition_expr_raw": condition_expr_raw,
        "condition_hash": cond_hash,
    }

    for option in option_list:
        option_scopes = (
            expansion.conditionals.narrow_with_option(effective_scopes, option)
            if expansion.conditional_evaluation
            else effective_scopes
        )
        option_fields = {
            "condition_option_id": str(option.option_id or "default"),
            "condition_option_summary": str(option.filter_summary or ""),
            "condition_services": normalized_token_frozenset(option.narrowed_services),
            "condition_resource_types": normalized_token_frozenset(option.narrowed_resource_types),
            "condition_name_prefixes": normalized_token_frozenset(option.narrowed_prefixes),
            "condition_name_equals": normalized_token_frozenset(option.narrowed_equals),
        }

        for effective_scope in option_scopes:
            effective_scope_type = expansion.scope_type_by_name.get(effective_scope, attached_type)
            effective_scope_display = expansion.scope_display_by_name.get(effective_scope) or _scope_leaf(effective_scope)
            entry_project_id = expansion.project_id_by_scope.get(effective_scope) or project_id
            emitted_scope_ref = binding_scope_token(
                effective_scope_type,
                effective_scope,
                project_id=entry_project_id,
            )
            entries.append(
                BindingPlusScopeEntry(
                    **common_entry_fields,
                    **static_entry_fields,
                    **option_fields,
                    binding_composite_id=_binding_composite_id(
                        role_name=role_token,
                        attached_scope_token=emitted_scope_ref,
                        source_scope_token=attached_scope_ref,
                        condition_hash=cond_hash,
                    ),
                    attached_scope_name=effective_scope,
                    attached_scope_type=effective_scope_type,
                    attached_scope_display=effective_scope_display,
                    effective_scope_name=effective_scope,
                    effective_scope_type=effective_scope_type,
                    effective_scope_display=effective_scope_display,
                    project_id=entry_project_id,
                    inherited=effective_scope != attached_scope,
                )
            )


# Expand raw IAM binding rows into normalized BindingPlusScopeEntry objects,
# including inheritance fan-out and condition option narrowing.
def _section_build_binding_entries(
    *,
    context,
    scope_resource_indexes: ScopeResourceIndexes,
    member_binding_index: dict[str, Any],
    role_to_permissions: dict[str, set[str]],
    expand_inheritance: bool,
    conditional_evaluation: bool,
) -> list[BindingPlusScopeEntry]:
    # Convert canonical `binding_records` rows into normalized
    # BindingPlusScopeEntry rows.
    #
    # Example input record (from member_binding_index[*][*]["binding_records"]):
    # {
    #   "role_name": "roles/storage.objectViewer",
    #   "attached_scope_type": "project",
    #   "attached_scope_name": "projects/123456789012",
    #   "project_id": "my-project",
    #   "condition": {"expression": "resource.name.startsWith('projects/_/buckets/prod-')"},
    #   "record_origin": "direct" | "convenience",
    #   "derived_from": "projectViewer:my-project"  # convenience-only
    # }
    #
    # Example output entries:
    # - 1 direct entry for project scope (when no inheritance/condition fan-out)
    # - N entries when:
    #   - org/folder inheritance expands to descendant scopes, and/or
    #   - condition evaluation yields multiple narrowed options.
    hierarchy = context.hierarchy_data()
    scope_type_by_name = hierarchy["scope_type_by_name"]
    scope_display_by_name = hierarchy["scope_display_by_name"]
    conditionals = StatementConditionalsEngine(enabled=conditional_evaluation)
    # Memoize one frozenset per distinct role (role_to_permissions already merges predefined +
    # custom roles upstream). Without this, every binding record allocates its OWN frozenset of
    # the same permissions -- N_records copies collapse to <= number of distinct roles. The
    # frozenset is immutable and read-only downstream, so sharing it is byte-identical.
    _role_perms_fs: dict[str, frozenset[str]] = {
        role: frozenset(perms) for role, perms in role_to_permissions.items()
    }
    _EMPTY_FS: frozenset[str] = frozenset()
    entries: list[BindingPlusScopeEntry] = []
    expansion = _ScopedExpansionContext(
        conditional_evaluation=conditional_evaluation,
        conditionals=conditionals,
        expand_inheritance=expand_inheritance,
        children_by_parent=hierarchy["children_by_parent"],
        scope_type_by_name=scope_type_by_name,
        scope_display_by_name=scope_display_by_name,
        project_id_by_scope=scope_resource_indexes.project_id_by_scope_name,
    )
    total_members = len(member_binding_index)
    total_resources = 0
    total_binding_records = 0
    for resource_map in member_binding_index.values():
        if not isinstance(resource_map, dict):
            continue
        total_resources += len(resource_map)
        for payload in resource_map.values():
            if not isinstance(payload, dict):
                continue
            binding_records = payload.get("binding_records") or []
            if isinstance(binding_records, list):
                total_binding_records += len(binding_records)
    print(
        "[*] Stage 2 tally: "
        f"members={total_members}, resources={total_resources}, binding_records={total_binding_records}"
    )
    processed_members = 0
    processed_resources = 0
    processed_binding_records = 0

    for member_key, resource_map in member_binding_index.items():
        processed_members += 1
        _print_stage2_progress_inline(
            processed_members=processed_members,
            total_members=total_members,
            processed_resources=processed_resources,
            total_resources=total_resources,
            processed_binding_records=processed_binding_records,
            total_binding_records=total_binding_records,
        )
        if not isinstance(resource_map, dict):
            continue

        member_token = principal_node_id(member_key)

        # Step through each resoruce for a given member and its correspnding bindings
        for payload in resource_map.values():
            processed_resources += 1
            _print_stage2_progress_inline(
                processed_members=processed_members,
                total_members=total_members,
                processed_resources=processed_resources,
                total_resources=total_resources,
                processed_binding_records=processed_binding_records,
                total_binding_records=total_binding_records,
            )
            if not isinstance(payload, dict):
                continue
            binding_records = payload.get("binding_records") or []
            if not isinstance(binding_records, list):
                continue

            # Step through each binding for a given resource for a given member
            for raw_record in binding_records:
                processed_binding_records += 1
                _print_stage2_progress_inline(
                    processed_members=processed_members,
                    total_members=total_members,
                    processed_resources=processed_resources,
                    total_resources=total_resources,
                    processed_binding_records=processed_binding_records,
                    total_binding_records=total_binding_records,
                )
                
                # Inherited rows are generated from direct rows during simplification.
                # Skip them here and rely on this stage's fan-out logic.
                if raw_record.get("record_origin") == "inherited":
                    continue

                # Clone the source binding record and attach only the computed fields
                # needed by fan-out/emission. This keeps the flow close to upstream data.
                binding_ctx = dict(raw_record)
                condition = binding_ctx.get("condition") if isinstance(binding_ctx.get("condition"), dict) else None
                attached_scope_name = binding_ctx["attached_scope_name"]
                role_name = binding_ctx["role_name"]
                attached_type = canonical_scope_type_for_bindings(
                    binding_ctx["attached_scope_type"],
                    attached_scope_name,
                )
                project_id = binding_ctx.get("project_id", "")
                cond_hash = _condition_hash(condition)
                # When enum_gcp_policy_bindings encodes a conditional binding by appending
                # _withcond_<hash> to the role name, no condition dict is stored.  Recover
                # the condition signal from the suffix so the entry is marked conditional.
                if not cond_hash:
                    _wc_idx = role_name.find("_withcond_")
                    if _wc_idx != -1:
                        cond_hash = role_name[_wc_idx + len("_withcond_"):]
                attached_scope_ref = binding_scope_token(attached_type, attached_scope_name, project_id=project_id)
                source_scope_display = str(scope_display_by_name.get(attached_scope_name) or attached_scope_ref)

                binding_ctx.update(
                    {
                        "role_token": role_name,
                        "attached_scope": attached_scope_name,
                        "attached_type": attached_type,
                        "project_id": project_id,
                        "cond_hash": cond_hash,
                        "attached_scope_ref": attached_scope_ref,
                        "source_scope_display": source_scope_display,
                        "condition_dict": condition,
                    }
                )

                # _withcond_<hash> suffix is added by enum_gcp_policy_bindings to
                # create a unique key for conditional bindings; strip it before the
                # permission lookup so the base role's permission set is used.
                _perm_lookup_role = role_name
                _withcond_idx = role_name.find("_withcond_")
                if _withcond_idx != -1:
                    _perm_lookup_role = role_name[:_withcond_idx]
                common_entry_fields = {
                    # str; graph principal node key, ex: "user:alice@example.com"
                    "principal_id": member_token,
                    # str; convenience source if expanded, ex: "projectViewer:my-project"
                    "expanded_from_convenience_member": binding_ctx.get("derived_from", ""),
                    # str; IAM role bound on source scope, ex: "roles/storage.objectViewer"
                    "role_name": role_name,
                    # frozenset[str]; resolved role permissions, ex: {"storage.objects.get", ...}
                    "permissions": _role_perms_fs.get(_perm_lookup_role, _EMPTY_FS),
                }

                # Fan out into effective-scope rows.
                # This is where one binding can become many entries:
                # - inheritance fan-out: org/folder -> descendant projects/folders
                # - condition fan-out: one condition -> multiple narrowed options
                #
                # Each emitted BindingPlusScopeEntry keeps:
                # - source scope metadata (where role is granted)
                # - effective scope metadata (where role applies after fan-out)
                # - condition option metadata (for conditional narrowing downstream)
                _append_scoped_binding_entries(
                    entries=entries,
                    common_entry_fields=common_entry_fields,
                    binding_ctx=binding_ctx,
                    expansion=expansion,
                )

    _print_stage2_progress_inline(
        processed_members=processed_members,
        total_members=total_members,
        processed_resources=processed_resources,
        total_resources=total_resources,
        processed_binding_records=processed_binding_records,
        total_binding_records=total_binding_records,
        force=True,
    )

    # Output: normalized list consumed by base and advanced IAM edge emitters.
    return entries


# Stage 2 public entrypoint:
# resolve all IAM bindings into normalized composite entries and publish them as
# context artifact `resolved_bindings_composite` for later graph-emission stages.
def build_resolved_binding_entries(
    context,
) -> list[BindingPlusScopeEntry]:
    """
    Build normalized IAM binding+scope entries used by all IAM graph passes.

    Input sources:
    - simplified hierarchy IAM bindings (`member_binding_index`)
    - custom role definitions (`iam_custom_roles`)
    - hierarchy/scope indexes from context

    What this does:
    - expands each IAM binding into typed objects (one object per principal+role+effective scope)
    - resolves role -> permission sets (predefined map + custom role permissions)
    - fans out inherited scope coverage (org/folder -> descendants) when enabled
    - applies conditional option expansion/narrowing metadata when enabled
    - emits single-permission and multi-permission IAM dangerous-edge graph relationships

    Output:
    - list[BindingPlusScopeEntry] where each row has principal, role, permissions,
      source/attached/effective scope metadata, inheritance flags, and condition metadata
    - writes entries to `resolved_bindings_composite` and merged emit stats to
      `iam_policy_bindings_stage_stats`
    """
    # ---------------------------------------------------------------------
    # SECTION 10: Load role/permission maps and record dangerous-rule coverage
    # ---------------------------------------------------------------------
    scope_resource_indexes = context.scope_resource_indexes()
    simplified_base = context.simplified_hierarchy_permissions(include_inferred_permissions=False)
    member_binding_index = simplified_base["member_binding_index"]
    expand_inheritance = bool(context.options.expand_inheritance)
    conditional_evaluation = bool(context.options.conditional_evaluation)
    iam_roles_rows = context.rows("iam_custom_roles")

    permission_to_roles = _load_permission_to_roles()
    role_to_permissions = _invert_permission_to_roles(permission_to_roles)
    for role_name, perms in _custom_role_permissions(iam_roles_rows).items():
        role_to_permissions.setdefault(role_name, set()).update(perms)
    normalized_single_rules, normalized_multi_rules = _dangerous_rules_by_family(context)
    binding_permission_coverage = _binding_rule_permission_map_coverage(
        permission_to_roles=permission_to_roles,
        single_rules=normalized_single_rules,
        multi_rules=normalized_multi_rules,
    )
    context.set_artifact("binding_permission_map_coverage", binding_permission_coverage)
    context.set_artifact("binding_unsupported_rule_names", list(binding_permission_coverage.get("unsupported_rule_names") or []))
    context.set_artifact("binding_unmapped_permissions", list(binding_permission_coverage.get("unmapped_permissions") or []))

    # ---------------------------------------------------------------------
    # SECTION 20: Expand raw binding rows into normalized composite entries
    # ---------------------------------------------------------------------
    # `member_binding_index` is keyed by principal member, then by resource.
    # We iterate each member -> resource -> binding-record set and emit normalized
    # BindingPlusScopeEntry rows for downstream edge generation.
    #
    # Mini example input shape:
    # {
    #   "user:alice@example.com": {
    #     "projects/my-project": {
    #       "binding_records": [
    #         {
    #           "role_name": "roles/storage.objectViewer",
    #           "attached_scope_name": "projects/123456789012",
    #           "attached_scope_type": "project",
    #           "project_id": "my-project",
    #           "record_origin": "direct"
    #         }
    #       ]
    #     }
    #   }
    # }
    #
    # Example output:
    # - one entry per effective scope/condition option, e.g.
    #   principal_id="user:alice@example.com", role_name="roles/storage.objectViewer",
    #   attached_scope_name="projects/123456789012", inherited=False
    entries = _section_build_binding_entries(
        context=context,
        scope_resource_indexes=scope_resource_indexes,
        member_binding_index=member_binding_index,
        role_to_permissions=role_to_permissions,
        expand_inheritance=expand_inheritance,
        conditional_evaluation=conditional_evaluation,
    )

    # ---------------------------------------------------------------------
    # SECTION 30: Publish artifact for downstream IAM binding emitters
    # ---------------------------------------------------------------------
    context.set_artifact("resolved_bindings_composite", entries)

    # ---------------------------------------------------------------------
    # SECTION 40: Emit single-permission IAM dangerous edges
    # ---------------------------------------------------------------------
    step_stats = build_iam_bindings_single_permissions(context) or {}

    # ---------------------------------------------------------------------
    # SECTION 50: Emit multi-permission/combo IAM dangerous edges
    # ---------------------------------------------------------------------
    advanced_step_stats = build_iam_bindings_multi_permission_graph(context) or {}
    step_stats.update({f"advanced_{key}": value for key, value in dict(advanced_step_stats).items()})
    context.set_artifact("iam_policy_bindings_stage_stats", step_stats)
    return entries
