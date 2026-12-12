from __future__ import annotations

import json
import sys
from functools import lru_cache
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Tuple

# Property keys whose string VALUES repeat across huge numbers of edges/nodes (per-rule
# or per-kind constants: the same rule description/example command/role on every edge a
# rule emits). Interning only these collapses the duplicates to one shared object without
# polluting the intern table with unique ids (node_id / scope names, which never repeat).
_INTERN_PROP_KEYS: frozenset[str] = frozenset({
    "rule_description",
    "example_gcpwn_command",
    "example_gcloud_command",
    "example_curl_command",
    "example_curl_command_caveats",
    "rule_name",
    "source",
    "role_name",
    "edge_type",
    "binding_origin",
    "attached_scope_type",
    "source_scope_type",
    "description",
})


def _intern_repeated_props(properties: Dict[str, Any]) -> Dict[str, Any]:
    """Intern the string values of known-repeated property keys in place.

    No-op for every other key, so unique ids are never interned. Returns the same
    dict for convenient chaining.
    """
    for key in _INTERN_PROP_KEYS:
        value = properties.get(key)
        if type(value) is str:
            properties[key] = sys.intern(value)
    return properties

from gcpwn.core.utils.iam_principals import canonical_iam_member
from gcpwn.core.utils.module_helpers import extract_path_tail, load_mapping_data, parse_json_value, split_path_tokens
from gcpwn.modules.opengraph.utilities.helpers.graph.normalization import (
    RESOURCE_TOKEN_TO_NODE_TYPE,
    normalize_resource_type_token,
    normalized_token_list,
)

RESOURCE_DERIVED_EXPORT_STRING_LIMIT = 100
RESOURCE_DERIVED_EXPORT_TRUNCATION_SUFFIX = "[TRUNCATED]"

# slots=True drops the per-instance __dict__ (~a third of the object overhead). On a
# large graph the node_map/edge_map hold millions of these, so it is a direct, no-output
# memory saving. Export reads the fields directly (node.node_id / edge.properties / ...),
# so no __dict__/vars() consumer breaks.
@dataclass(frozen=True, slots=True)
class OpenGraphNode:
    """In-memory OpenGraph node model used during pipeline assembly."""
    node_id: str
    node_type: str
    properties: Dict[str, Any]


@dataclass(frozen=True, slots=True)
class OpenGraphEdge:
    """In-memory OpenGraph edge model used during pipeline assembly."""
    source_id: str
    destination_id: str
    edge_type: str
    properties: Dict[str, Any]

def principal_node_id(member: str) -> str:
    """
    Normalize an IAM member string into the canonical token used as a principal's
    OpenGraph node id.

    This is the single source of truth for principal node identity across the whole
    OpenGraph pipeline: the returned string is used verbatim as the BloodHound node
    `id` for that principal, so any two members that should collapse to one node MUST
    normalize to the same token here. The prefix alias map is shared with the
    process-bindings path via core `canonical_iam_member`; the only graph-specific
    rule is that `deleted:` principals are dropped (return "") so they never become
    nodes.

    Example:
    - input:  "users:alice@example.com"
    - output: "user:alice@example.com"

    Returns the canonical token, or "" for empty/deleted members (which callers treat
    as "do not emit").
    """
    # Canonical principal/member ID normalizer used throughout OpenGraph. The prefix
    # alias map is shared with the process-bindings path via core canonical_iam_member;
    # the only graph-specific rule is dropping deleted: principals from the graph.
    token = str(member or "").strip()
    if not token:
        return ""
    if token.lower().startswith("deleted:"):
        return ""
    return canonical_iam_member(token)


def principal_display_name(member: str) -> str:
    """Return a user-facing principal label (usually the right side of prefix:value)."""
    token = principal_node_id(member)
    if not token:
        return ""
    if token in {"allUsers", "allAuthenticatedUsers"}:
        return token
    if token.startswith("principal://") or token.startswith("principalSet://"):
        return token
    if ":" not in token:
        return token
    _prefix, value = token.split(":", 1)
    cleaned = value.split("?", 1)[0].strip()
    return cleaned or token


def principal_type(member: str) -> str:
    """
    Map a canonical principal token to its primary OpenGraph node type (kind).

    The returned string is the principal's primary BloodHound `kind` (e.g. GoogleUser,
    GCPServiceAccount, GoogleGroup). It is part of the external OpenGraph contract:
    these exact kind tokens are consumed by the BloodHound import. `GCPPrincipal` is the
    generic fallback and is later upgraded to a more specific kind by
    OpenGraphBuilder._prefer_node_type when the member prefix becomes known.
    """
    value = principal_node_id(member)

    if value.startswith("principalSet://"):
        return "GCPPrincipalSet"
    if value.startswith("user:"):
        return "GoogleUser"
    if value.startswith("serviceAccount:"):
        return "GCPServiceAccount"
    if value.startswith("group:"):
        return "GoogleGroup"
    if value.startswith("domain:"):
        return "GCPDomainPrincipal"
    if value == "allUsers":
        return "GCPAllUsers"
    if value == "allAuthenticatedUsers":
        return "GCPAllAuthenticatedUsers"
    if value.startswith(("projectOwner:", "projectEditor:", "projectViewer:")):
        return "GCPConvenienceMember"
    return "GCPPrincipal"


def _resource_short_key(name: str) -> str:
    """Return ``leaf@project_id`` for a full GCP resource path, or the path as-is if
    no project segment is found.  The leaf is the last ``/``-separated token.
    This is used as the compact node-id key; the full path is stored in properties."""
    full = str(name or "").strip()
    if not full or "/" not in full:
        return full
    leaf = resource_leaf_name(full)
    if not leaf:
        return full
    parts = full.split("/")
    project_id = ""
    for i, part in enumerate(parts):
        if part == "projects" and i + 1 < len(parts):
            project_id = parts[i + 1]
            break
    return f"{leaf}@{project_id}" if project_id else leaf


def resource_node_id(name: str) -> str:
    """
    Build the canonical OpenGraph node id for a GCP resource.

    Format: ``resource:<leaf>@<project_id>`` — the leaf name and project id are
    enough to identify the resource in display and for BloodHound path traversal.
    The full resource path is stored in the node's ``resource_name`` property.
    The ``resource:`` prefix is load-bearing for node-section classification.
    """
    return f"resource:{_resource_short_key(name)}"


def cap_update_node_id(name: str, rule_name: str = "") -> str:
    """
    Build the node id for a resource's UPDATE capability node.

    Without rule_name: ``cap:UPDATE:<name>`` — the generic Stage-4 clone that
    carries RunsAs edges (unreachable from combo attack paths).
    With rule_name: ``<name>#<rule>`` — rule-specific intermediate node used by
    combo paths; placing the resource name first makes the path human-readable
    in raw JSON, and the ``#rule`` suffix prevents cross-rule false paths in
    BloodHound.
    """
    key = _resource_short_key(name)
    if rule_name:
        return f"{key}#{rule_name}"
    return f"cap:UPDATE:{key}"


def resource_leaf_name(resource_name: str) -> str:
    """Return the tail segment of a resource path for display and matching."""
    token = str(resource_name or "").strip()
    if not token:
        return ""
    return extract_path_tail(token, default=token)


def canonical_target_node_ref(resource_name: str, resource_type: str | None) -> tuple[str, str]:
    """Return (node_id, node_kind) for a binding / dangerous-edge TARGET resource.

    A service-account target COLLAPSES onto its principal node -- id
    ``serviceAccount:<email>`` (via principal_node_id, so it matches the principal path
    exactly), kind ``GCPServiceAccount``. This makes a service account a SINGLE graph
    node that is both an actor (its own outgoing access) and an object (incoming edges
    that target it, e.g. CAN_IMPERSONATE_SA / CAN_MODIFY_SA_IAM / actAs). Without it the
    SA also gets a separate ``resource:projects/.../serviceAccounts/<email>``
    (GCPServiceAccountResource) node, and the two -- same real SA, one as actor and one
    as object -- stay disconnected, severing attack-path traversal through the SA.

    Only collapses when the SA resource leaf is an email (the principal node's key); a SA
    named by numeric unique id can't be matched to the email-keyed principal, so it stays
    a resource node. Every non-SA resource keeps the normal ``resource:<name>`` id.
    """
    name = str(resource_name or "").strip()
    node_kind = gcp_resource_node_type(resource_type)
    if node_kind == "GCPServiceAccountResource":
        leaf = resource_leaf_name(name)
        if "@" in leaf:
            principal_id = principal_node_id(f"serviceAccount:{leaf}")
            if principal_id:
                return principal_id, "GCPServiceAccount"
    return resource_node_id(name), node_kind


def resource_location_token(resource_name: str) -> str:
    """Extract location/region/zone token from a resource path when present."""
    token = str(resource_name or "").strip()
    if not token:
        return ""
    parts = split_path_tokens(token, separator="/", drop_empty=True)
    lowered = [str(part or "").strip().lower() for part in parts]
    for idx, part in enumerate(lowered):
        if part in {"locations", "regions", "zones"} and idx + 1 < len(parts):
            return str(parts[idx + 1] or "").strip()
    return ""


def resource_display_label(
    resource_name: str,
    *,
    resource_type: str = "",
    project_id: str = "",
) -> str:
    """
    Human-friendly node label for resources.

    Project preference:
    - Use project_id as the primary display token when available.
    - If the backing project resource leaf is numeric (project number), append
      it for context: "<project_id> (<project_number>)".
    """
    token = str(resource_name or "").strip()
    leaf = resource_leaf_name(token) or token
    kind = str(resource_type or "").strip().lower()
    project_token = str(project_id or "").strip()

    is_project = kind == "project" or (not kind and token.startswith("projects/"))
    if is_project and project_token:
        if leaf and project_token.lower() != leaf.lower():
            return f"{project_token} ({leaf})"
        return project_token

    return leaf


def is_convenience_member(member: str) -> bool:
    """Detect GCP convenience members (projectOwner/projectEditor/projectViewer)."""
    token = principal_node_id(member)
    return token.startswith(("projectOwner:", "projectEditor:", "projectViewer:"))


_SERVICE_AGENT_PATTERNS_MAPPING_FILE = "og_service_agent_patterns.json"
_SERVICE_AGENT_PLACEHOLDERS: tuple[tuple[str, str], ...] = (
    ("PROJECT_NUMBER", r"\d+"),
    ("FOLDER_NUMBER", r"\d+"),
    ("ORGANIZATION_NUMBER", r"\d+"),
    ("IDENTIFIER", r"[a-z0-9-]+"),
)
_SERVICE_AGENT_ROLE_REGEX = re.compile(r"^roles\/[a-z0-9_.-]*serviceagent[a-z0-9_.-]*$", re.IGNORECASE)


def _compile_service_agent_regex(template: str) -> re.Pattern[str]:
    """Compile a service-agent template string into a concrete email-matching regex."""
    escaped = re.escape(str(template or "").strip())
    for placeholder, replacement in _SERVICE_AGENT_PLACEHOLDERS:
        escaped = escaped.replace(re.escape(placeholder), replacement)
    return re.compile(rf"^{escaped}$", re.IGNORECASE)


@lru_cache(maxsize=1)
def _service_agent_matchers() -> list[tuple[re.Pattern[str], str]]:
    """Load and cache compiled service-agent matchers from mapping JSON."""
    try:
        payload = load_mapping_data(_SERVICE_AGENT_PATTERNS_MAPPING_FILE, kind="json")
    except Exception:
        return []
    if not isinstance(payload, list):
        return []

    seen_templates: set[str] = set()
    matchers: list[tuple[re.Pattern[str], str]] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        template = str(row.get("pattern") or "").strip()
        if not template or template in seen_templates:
            continue
        seen_templates.add(template)
        try:
            matcher = _compile_service_agent_regex(template)
        except re.error:
            continue
        matchers.append((matcher, template))
    return matchers


def service_account_agent_metadata(email: str) -> dict[str, Any]:
    """
    Classify service-account emails that look like Google-managed service agents.
    Matching uses the static, hardcoded pattern inventory in
    `gcpwn/mappings/og_service_agent_patterns.json`.
    """
    token = str(email or "").strip().lower()
    if not token:
        return {"is_service_agent": False, "service_agent_pattern": ""}

    for matcher, template in _service_agent_matchers():
        if matcher.match(token):
            return {"is_service_agent": True, "service_agent_pattern": template}

    return {"is_service_agent": False, "service_agent_pattern": ""}


def role_agent_metadata(role_name: str) -> dict[str, Any]:
    """
    Classify IAM role identifiers that look like service-agent roles.

    Examples that should match:
    - roles/cloudfunctions.serviceAgent
    - roles/firebase.managementServiceAgent
    """
    token = str(role_name or "").strip()
    if not token:
        return {"service_agent_role": False}
    return {"service_agent_role": bool(_SERVICE_AGENT_ROLE_REGEX.match(token))}


def principal_member_properties(member: str) -> dict[str, Any]:
    """
    Common principal-node properties. Includes service-agent classification for
    serviceAccount:* members.
    """
    token = principal_node_id(member)
    friendly_name = principal_display_name(token)
    props: dict[str, Any] = {
        "member": token,
        "name": friendly_name or token,
        "display_name": friendly_name or token,
    }
    if token.startswith("serviceAccount:"):
        email = token.split(":", 1)[1].strip().lower()
        if email:
            props["email"] = email
            props.update(service_account_agent_metadata(email))
    return props


def gcp_resource_node_type(resource_type: str | None) -> str:
    """
    Map GCPwn resource_type tokens (iam_allow_policies.resource_type)
    to nicer OpenGraph node types.
    """
    token = normalize_resource_type_token(resource_type)
    if not token:
        return "GCPResource"
    if token in RESOURCE_TOKEN_TO_NODE_TYPE:
        return RESOURCE_TOKEN_TO_NODE_TYPE[token]
    return f"GCP{token.title()}"


def _merge_opengraph_edge_properties(
    existing: dict[str, Any] | None, incoming: dict[str, Any] | None
) -> dict[str, Any]:
    """Deterministically merge two edge property dicts when edges collapse onto one key.

    Used when node dedup redirects several incoming edges onto a single canonical node:
    list-valued evidence (scope ids, contributing bindings/roles/permissions,
    permission_source_summary) becomes the sorted union so the surviving edge reflects ALL
    merged contributors, and scalar conflicts resolve to a canonical value (smaller string
    form) so the result never depends on which edge was processed first."""
    merged: dict[str, Any] = dict(existing or {})
    for key, inc_val in (incoming or {}).items():
        if key not in merged:
            merged[key] = inc_val
            continue
        cur_val = merged[key]
        if isinstance(cur_val, list) and isinstance(inc_val, list):
            union = list(cur_val)
            for item in inc_val:
                if item not in union:
                    union.append(item)
            if union and all(isinstance(item, str) for item in union):
                union = sorted(union)
            merged[key] = union
        elif cur_val != inc_val:
            # Deterministic scalar tie-break, independent of processing order.
            merged[key] = cur_val if str(cur_val) <= str(inc_val) else inc_val
    return merged


class OpenGraphBuilder:
    """
    In-memory accumulator for the OpenGraph being assembled across all pipeline stages.

    Holds the canonical node/edge maps that every stage mutates by calling add_node /
    add_edge. Identity rules that the whole pipeline relies on:
    - nodes are keyed by node_id (the canonical principal/resource id); repeated
      add_node calls MERGE into the existing node rather than overwriting it.
    - edges are keyed by (source_id, edge_type, destination_id); the first edge for a
      key wins and later duplicates are ignored (see add_edge).
    Not thread-safe; the OpenGraph stages run on the main thread.
    """

    def __init__(self) -> None:
        """Initialize empty node/edge maps keyed for fast de-duplication."""
        self.node_map: Dict[str, OpenGraphNode] = {}
        self.edge_map: Dict[Tuple[str, str, str], OpenGraphEdge] = {}

    @staticmethod
    def _prefer_node_type(existing: str, incoming: str) -> str:
        """
        Prefer the more-specific node type when we learn it later.

        Example:
          - a principal may be created as GCPPrincipal first, then upgraded to
            GoogleUser / GoogleGroup / GCPServiceAccount when the member prefix is known.
        """
        existing = str(existing or "").strip()
        incoming = str(incoming or "").strip()
        if not existing:
            return incoming
        if not incoming or existing == incoming:
            return existing

        generic = {"GCPPrincipal", "GCPResource"}
        if existing in generic and incoming not in generic:
            return incoming
        return existing

    @staticmethod
    def _merge_nested_dict_missing(existing_value: dict[str, Any], incoming_value: dict[str, Any]) -> dict[str, Any]:
        """Merge nested dict fields without overwriting already-populated values."""
        merged = dict(existing_value or {})
        for key, value in (incoming_value or {}).items():
            if key not in merged:
                if value not in (None, "", [], {}):
                    merged[key] = value
                continue
            existing_child = merged.get(key)
            if isinstance(existing_child, dict) and isinstance(value, dict):
                merged[key] = OpenGraphBuilder._merge_nested_dict_missing(existing_child, value)
        return merged

    def add_node(self, node_id: str, node_type: str, **properties: Any) -> None:
        """
        Insert a node, or merge into an existing one with the same node_id.

        Merge semantics matter because a node is frequently re-asserted by several
        stages with partial knowledge: existing property values are NEVER overwritten
        (only missing keys and empty values are filled, nested dicts merged key-wise),
        and the node_type is upgraded toward the more specific kind via
        _prefer_node_type. This is why a principal first seen as GCPPrincipal can later
        become GoogleUser without losing properties.
        """
        node_type = sys.intern(node_type) if type(node_type) is str else node_type
        # Drop None-valued properties at store time: the exporter strips every None property
        # (edge_to_opengraph/node_to_opengraph: `{k:v ... if v is not None}`) and the merge
        # below already skips None, so storing them is pure waste -- byte-identical to keep them
        # out, and it shrinks the per-object properties dict (the dominant builder-floor cost).
        if any(v is None for v in properties.values()):
            properties = {k: v for k, v in properties.items() if v is not None}
        if node_id in self.node_map:
            existing = self.node_map[node_id]
            merged = self._merge_nested_dict_missing(existing.properties, properties)
            chosen_type = self._prefer_node_type(existing.node_type, node_type)
            self.node_map[node_id] = OpenGraphNode(node_id=node_id, node_type=chosen_type, properties=_intern_repeated_props(merged))
            return
        self.node_map[node_id] = OpenGraphNode(node_id=node_id, node_type=node_type, properties=_intern_repeated_props(properties))

    def add_edge(self, source_id: str, destination_id: str, edge_type: str, **properties: Any) -> None:
        """
        Insert an edge keyed by (source_id, edge_type, destination_id); first write wins.

        De-duplication is by that triple only, so the FIRST add_edge for a key keeps its
        properties and all later ones are silently dropped. Callers that need to merge
        properties onto an already-present edge (e.g. collapsed dangerous-role edges in
        the binding emitters) must read builder.edge_map and rewrite the entry directly
        rather than relying on add_edge.
        """
        edge_type = sys.intern(edge_type) if type(edge_type) is str else edge_type
        key = (source_id, edge_type, destination_id)
        if key in self.edge_map:
            return
        # Drop None-valued properties: the exporter strips them anyway (edge_to_opengraph:
        # `{k:v ... if v is not None}`), and add_edge is first-write-wins (no merge), so this
        # is byte-identical and trims the per-edge properties dict -- the dominant memory held
        # in edge_map for a large combo graph.
        if any(v is None for v in properties.values()):
            properties = {k: v for k, v in properties.items() if v is not None}
        self.edge_map[key] = OpenGraphEdge(
            source_id=source_id,
            destination_id=destination_id,
            edge_type=edge_type,
            properties=_intern_repeated_props(properties),
        )

    def _dedup_nodes_by_fingerprint(
        self,
        node_ids: "set[str]",
        prefix_fn: "Callable[[str], str]",
    ) -> "Tuple[int, int]":
        """
        Shared dedup core: merge nodes in *node_ids* that share a (prefix, outgoing-edge-set)
        fingerprint.  The canonical survivor per group is the member with the shortest ID.
        Incoming edges are redirected to the canonical; merged nodes and their now-duplicate
        outgoing edges are removed.

        Returns (nodes_removed, edges_removed).
        """
        from collections import defaultdict

        if not node_ids:
            return 0, 0

        outgoing: dict[str, set] = {nid: set() for nid in node_ids}
        for (src, etype, dst) in self.edge_map:
            if src in node_ids:
                outgoing[src].add((etype, dst))

        groups: dict[tuple, list[str]] = defaultdict(list)
        for nid in node_ids:
            key = (prefix_fn(nid), frozenset(outgoing[nid]))
            groups[key].append(nid)

        nodes_removed = edges_removed = 0

        for members in groups.values():
            if len(members) <= 1:
                continue

            # Shortest id wins, tie-broken lexicographically so the surviving node is
            # deterministic. Without the lexicographic tie-break, equal-length hash ids
            # (combo_iambinding@...#<10hex>) resolved by set-iteration order, churning the
            # surviving combo node id run-to-run and breaking graph reproducibility.
            canonical_id = min(members, key=lambda nid: (len(nid), nid))
            # Process merged members and their incoming edges in a stable order. When several
            # merged nodes carry an incoming edge with the same (src, etype), those edges
            # collapse onto one key at the canonical node; merging their properties (rather
            # than first/last-write-wins over a set-ordered sequence) makes the surviving
            # edge both deterministic and a faithful union of all merged evidence.
            for old_id in sorted(member for member in members if member != canonical_id):
                for old_key in sorted((s, e, d) for (s, e, d) in list(self.edge_map) if d == old_id):
                    src, etype, _ = old_key
                    new_key = (src, etype, canonical_id)
                    old_edge = self.edge_map.pop(old_key)
                    if new_key not in self.edge_map:
                        self.edge_map[new_key] = OpenGraphEdge(
                            source_id=src,
                            destination_id=canonical_id,
                            edge_type=etype,
                            properties=old_edge.properties,
                        )
                    else:
                        existing = self.edge_map[new_key]
                        self.edge_map[new_key] = OpenGraphEdge(
                            source_id=existing.source_id,
                            destination_id=existing.destination_id,
                            edge_type=existing.edge_type,
                            properties=_merge_opengraph_edge_properties(
                                existing.properties, old_edge.properties
                            ),
                        )
                        edges_removed += 1

                for out_key in [(s, e, d) for (s, e, d) in list(self.edge_map) if s == old_id]:
                    del self.edge_map[out_key]
                    edges_removed += 1

                del self.node_map[old_id]
                nodes_removed += 1

        return nodes_removed, edges_removed

    def dedup_cap_nodes(self) -> Tuple[int, int]:
        """
        Post-processing pass: merge redundant intermediate attack-path nodes.

        Handles two node families that accumulate per-binding duplicates:

        1. CAP nodes (``CAP:RULE@scope_type:scope_name:hop_N:binding_id``):
           Created once per qualifying binding. When multiple bindings at the same
           scope satisfy the same rule and reach the same SA targets, their CAP
           nodes are semantically identical.  Two CAP nodes merge iff they share
           the ``CAP:RULE@scope_type:scope_name:hop_N`` prefix AND have an identical
           outgoing edge set.

        2. combo_iambinding nodes (``combo_iambinding:RULE@scope#hash``):
           Created once per unique pair of contributing bindings satisfying a
           multi-permission rule.  Two combo nodes merge iff they share the
           ``combo_iambinding:RULE@scope`` prefix (stripping the ``#hash``) AND
           have an identical outgoing edge set.

        The canonical survivor in each group is the member with the shortest ID.
        All incoming edges to merged nodes are redirected to the canonical; merged
        nodes and their now-duplicate outgoing edges are deleted.

        Returns (nodes_removed, edges_removed).
        """
        _cap_prefix_re = re.compile(r'^(cap:new:[^@]+@[^#]+)')
        _combo_prefix_re = re.compile(r'^(combo_iambinding@[^#]+)')

        def _cap_prefix(nid: str) -> str:
            m = _cap_prefix_re.match(nid)
            return m.group(1) if m else nid

        def _combo_prefix(nid: str) -> str:
            m = _combo_prefix_re.match(nid)
            return m.group(1) if m else nid

        cap_ids = {nid for nid in self.node_map if nid.startswith("cap:new:")}
        combo_ids = {nid for nid in self.node_map if nid.startswith("combo_iambinding@")}

        n1, e1 = self._dedup_nodes_by_fingerprint(cap_ids, _cap_prefix)
        n2, e2 = self._dedup_nodes_by_fingerprint(combo_ids, _combo_prefix)

        return n1 + n2, e1 + e2


PRINCIPAL_KINDS = {
    "GCPAllUsers",
    "GCPAllAuthenticatedUsers",
    "GoogleUser",
    "GoogleGroup",
    "GCPServiceAccount",
    "GCPDomainPrincipal",
    "GCPConvenienceMember",
    "GCPPrincipal",
    # Synthetic "any authenticated user in this Workspace org" (self-join-open groups).
    "PrincipalsInOrg",
}

IAM_BINDING_KINDS = {
    "GCPIamBinding",
    "GCPIamGrant",
    "GCPIamSimpleBinding",
    "GCPIamMultiBinding",
}

def _standardize(value: Any, *, flatten: bool = False):
    """
    Normalize export values into stable, serializable primitives.

    When flatten=True, nested dicts are flattened to dotted keys.
    """
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None

    if flatten:
        result = {}
        stack = [("", value)]
        while stack:
            key_prefix, current = stack.pop()
            if not isinstance(current, dict):
                continue
            for raw_key in sorted(current.keys(), key=lambda x: str(x)):
                raw_val = current.get(raw_key)
                key = str(raw_key).strip()
                if not key:
                    continue
                full_key = f"{key_prefix}.{key}" if key_prefix else key
                if isinstance(raw_val, dict):
                    stack.append((full_key, raw_val))
                    continue
                normalized = _standardize(raw_val)
                if normalized is not None:
                    result[full_key] = normalized
        return {k: result[k] for k in sorted(result.keys())}

    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        normalized = {}
        for raw_key in sorted(value.keys(), key=lambda x: str(x)):
            key = str(raw_key).strip()
            if not key:
                continue
            child = _standardize(value.get(raw_key))
            if child is not None:
                normalized[key] = child
        return normalized or None
    if isinstance(value, list):
        if not value:
            return []
        normalized = []
        for item in value:
            if isinstance(item, str):
                item = item.strip()
                if not item:
                    continue
            if isinstance(item, (bool, int, float, str)):
                normalized.append(item)
                continue
            continue
        # Set-derived string collections (binding ids, permissions, roles, scope ids)
        # are produced in nondeterministic order; sort all-string lists so exports are
        # byte-reproducible. Non-string or mixed lists (e.g. numeric resource data, where
        # order may be meaningful) are left in their given order.
        if normalized and all(isinstance(item, str) for item in normalized):
            normalized = sorted(normalized)
        return normalized
    return None


def _collect_contributing_binding_permission_map(trimmed: dict[str, Any]) -> dict[str, list[str]]:
    """Collect/normalize binding->permissions attribution from map and flattened export forms."""
    output: dict[str, list[str]] = {}

    raw_map = trimmed.get("contributing_binding_permission_map")
    if isinstance(raw_map, dict):
        for binding_id, permissions in sorted(raw_map.items(), key=lambda item: str(item[0] or "").strip()):
            binding_token = str(binding_id or "").strip()
            if not binding_token:
                continue
            output[binding_token] = normalized_token_list(permissions)

    # Export normalization may flatten nested dicts into dotted keys:
    # contributing_binding_permission_map.<binding_id> = [perm1, perm2]
    for key, value in list(trimmed.items()):
        token = str(key or "").strip()
        if not token.startswith("contributing_binding_permission_map."):
            continue
        binding_token = token.split(".", 1)[1].strip()
        if not binding_token:
            continue
        merged = set(output.get(binding_token, []))
        merged.update(normalized_token_list(value))
        output[binding_token] = sorted(merged)

    return {
        binding_id: normalized_token_list(permissions)
        for binding_id, permissions in sorted(output.items(), key=lambda item: item[0])
    }


def _permission_source_summary_lines(
    *,
    binding_ids: list[str],
    permission_map: dict[str, list[str]],
) -> list[str]:
    """Render readable per-binding permission attribution summary lines."""
    if not binding_ids and not permission_map:
        return []

    lines: list[str] = []
    for binding_id in sorted(set(binding_ids) | set(permission_map.keys())):
        permissions = normalized_token_list(permission_map.get(binding_id, []))
        if permissions:
            lines.append(f"{binding_id}: {', '.join(permissions)}")
        else:
            lines.append(f"{binding_id}: [permission attribution unavailable]")
    return lines


def _normalized_permission_attribution(
    trimmed: dict[str, Any],
) -> dict[str, list[str]]:
    """Build normalized permission attribution fields used in exported graph payloads."""
    permission_source_map = _collect_contributing_binding_permission_map(trimmed)
    permission_source_bindings = normalized_token_list(trimmed.get("evidence_bindings"))
    if not permission_source_bindings:
        permission_source_bindings = normalized_token_list(trimmed.get("contributing_binding_ids"))
    if not permission_source_bindings and permission_source_map:
        permission_source_bindings = sorted(permission_source_map.keys())

    permissions_required_by_rule = normalized_token_list(trimmed.get("matched_permissions"))
    permissions_granted_from_bindings = normalized_token_list(trimmed.get("contributing_permissions"))
    if not permissions_granted_from_bindings and permission_source_map:
        permissions_granted_from_bindings = normalized_token_list(
            permission
            for permissions in permission_source_map.values()
            for permission in permissions
        )
    if not permissions_granted_from_bindings:
        permissions_granted_from_bindings = list(permissions_required_by_rule)

    permission_source_summary = _permission_source_summary_lines(
        binding_ids=permission_source_bindings,
        permission_map=permission_source_map,
    )

    return {
        "permissions_required_by_rule": permissions_required_by_rule,
        "permissions_granted_from_bindings": permissions_granted_from_bindings,
        "permission_source_bindings": permission_source_bindings,
        "permission_source_summary": permission_source_summary,
        "effective_permissions": permissions_required_by_rule or permissions_granted_from_bindings,
    }


def _scope_type_from_id(scope_id: str) -> str:
    """Derive the scope type from a resource-manager id prefix (organizations/111 -> org)."""
    token = str(scope_id or "").strip().lower()
    if token.startswith("organizations/"):
        return "org"
    if token.startswith("folders/"):
        return "folder"
    if token.startswith("projects/"):
        return "project"
    return ""


def _canonical_scope_type(scope_type: str) -> str:
    """Normalize scope-type spellings so 'organization' and 'org' compare equal."""
    token = str(scope_type or "").strip().lower()
    return "org" if token in {"org", "organization"} else token


def scope_ancestry_chain(start_scope: str, parent_by_name: dict[str, str]) -> list[str]:
    """Ancestry chain ``[start, parent, grandparent, ...]`` following ``parent_by_name`` until
    an empty parent or a cycle. Shared by principal inheritance expansion (stage 1) and deny
    coverage (stage 6); the latter normalizes a resource-level anchor to its project first."""
    start = str(start_scope or "").strip()
    if not start:
        return []
    chain = [start]
    seen = {start}
    cursor = start
    while True:
        parent = str(parent_by_name.get(cursor, "") or "").strip()
        if not parent or parent in seen:
            break
        seen.add(parent)
        chain.append(parent)
        cursor = parent
    return chain


def _readable_binding_label(binding_id: str) -> str:
    """Turn a binding composite id into a human label: 'roles/owner @ project:proj-a
    (inherited from org:111)'. Parses 'iambinding:<role>@<scope>[#src:<src>][#<suffix>]'."""
    token = str(binding_id or "").strip()
    for prefix in ("iambinding:", "combo_iambinding:"):
        if token.startswith(prefix):
            token = token[len(prefix):]
            break
    inherited_from = ""
    if "#src:" in token:
        token, src = token.split("#src:", 1)
        inherited_from = src.strip()
    elif "#" in token:
        token = token.split("#", 1)[0]  # drop a dedup suffix (#1, #abc123)
    role, sep, scope = token.partition("@")
    label = f"{role.strip()} @ {scope.strip()}" if sep and scope.strip() else role.strip() or token
    if inherited_from:
        label = f"{label} (inherited from {inherited_from})"
    return label


def _readable_permission_source_summary(
    *, trimmed: dict[str, Any], binding_ids: list[str], permission_map: dict[str, list[str]], effective: list[str]
) -> list[str]:
    """One readable 'role @ scope (inherited from X): perm1, perm2' line per contributing
    grant. Multi-binding edges enumerate each binding; single-grant edges attribute to the
    edge's own role@scope so the user always sees what-permission-from-what-role/resource."""
    lines: list[str] = []
    if permission_map:
        for bid in sorted(set(binding_ids) | set(permission_map.keys())):
            perms = normalized_token_list(permission_map.get(bid, []))
            body = ", ".join(perms) if perms else "[permission attribution unavailable]"
            lines.append(f"{_readable_binding_label(bid)}: {body}")
        return lines
    if binding_ids:
        for bid in sorted(set(binding_ids)):
            lines.append(f"{_readable_binding_label(bid)}: {', '.join(effective)}")
        return lines
    if effective:
        role = str(trimmed.get("role_name") or "").strip()
        scope = str(trimmed.get("attached_scope_display") or trimmed.get("attached_scope_id") or "").strip()
        label = f"{role} @ {scope}" if role and scope else (role or scope)
        src = str(trimmed.get("source_scope_display") or trimmed.get("source_scope_id") or "").strip()
        if trimmed.get("inherited") and src and src != scope:
            label = f"{label} (inherited from {src})"
        lines.append(f"{label}: {', '.join(effective)}" if label else ", ".join(effective))
    return lines


def _trim_export_properties(props: dict[str, Any], *, node_id: str = "") -> dict[str, Any]:
    """Remove redundant/noisy export properties and preserve high-value attribution fields."""
    trimmed = dict(props or {})

    # Prefer one lineage key for simpler graph payloads.
    if isinstance(trimmed.get("contributing_binding_ids"), list):
        if not isinstance(trimmed.get("evidence_bindings"), list) or not trimmed.get("evidence_bindings"):
            trimmed["evidence_bindings"] = list(trimmed.get("contributing_binding_ids") or [])
        trimmed.pop("contributing_binding_ids", None)
    contributing_roles = trimmed.get("contributing_roles")
    if isinstance(contributing_roles, list):
        if not isinstance(trimmed.get("matched_roles"), list) or not trimmed.get("matched_roles"):
            trimmed["matched_roles"] = list(contributing_roles or [])
        trimmed.pop("contributing_roles", None)
    if (
        isinstance(contributing_roles, list)
        and isinstance(trimmed.get("matched_roles"), list)
        and list(trimmed.get("matched_roles") or []) == list(contributing_roles or [])
    ):
        trimmed.pop("matched_roles", None)

    binding_display = str(trimmed.get("binding_display") or "").strip()
    display_name = str(trimmed.get("display_name") or "").strip()
    if binding_display:
        if not display_name or display_name == str(node_id or "").strip() or display_name == str(trimmed.get("name") or "").strip():
            trimmed["display_name"] = binding_display
        trimmed.pop("binding_display", None)

    # De-crowd (Moderate): collapse the ~6 overlapping permission fields to TWO readable
    # ones -- `permissions` (the effective permission list) + `permission_source_summary`
    # ('role @ scope (inherited from X): perm1, perm2' lines). Everything a user needs
    # (what permission, from what role/scope) without the raw duplicate bags.
    permission_attribution = _normalized_permission_attribution(trimmed)
    effective_permissions = permission_attribution.get("effective_permissions") or []
    source_map = _collect_contributing_binding_permission_map(trimmed)
    source_bindings = permission_attribution.get("permission_source_bindings") or []
    if isinstance(effective_permissions, list) and effective_permissions:
        trimmed["permissions"] = list(effective_permissions)
    summary = _readable_permission_source_summary(
        trimmed=trimmed, binding_ids=source_bindings, permission_map=source_map, effective=list(effective_permissions),
    )
    if summary:
        trimmed["permission_source_summary"] = summary
    # Drop the redundant raw/duplicate permission + role bags now folded into the two above.
    for redundant in (
        "matched_permissions", "contributing_permissions", "evidence_bindings", "contributing_binding_ids",
        "permissions_required_by_rule", "permissions_granted_from_bindings", "permission_source_bindings",
        "permission", "single_permission", "matched_roles", "contributing_roles",
    ):
        trimmed.pop(redundant, None)

    if (
        str(trimmed.get("collapsed_edge_description") or "").strip()
        and str(trimmed.get("collapsed_edge_description") or "").strip()
        == str(trimmed.get("rule_description") or "").strip()
    ):
        trimmed.pop("collapsed_edge_description", None)

    if not bool(trimmed.get("inherited")):
        if trimmed.get("source_scope_id") == trimmed.get("attached_scope_id"):
            trimmed.pop("source_scope_id", None)
        if trimmed.get("source_scope_type") == trimmed.get("attached_scope_type"):
            trimmed.pop("source_scope_type", None)
        if trimmed.get("source_scope_display") == trimmed.get("attached_scope_display"):
            trimmed.pop("source_scope_display", None)

    # Drop effective_scope_* when identical to attached_scope_* (the common non-inherited
    # case) -- the source_scope_* fields already carry any inheritance origin.
    for suffix in ("id", "type", "display"):
        if trimmed.get(f"effective_scope_{suffix}") == trimmed.get(f"attached_scope_{suffix}"):
            trimmed.pop(f"effective_scope_{suffix}", None)

    # Drop pure-noise condition scaffolding when there is no condition.
    if not bool(trimmed.get("conditional")):
        for noise in ("condition_services", "condition_resource_types", "condition_name_prefixes",
                      "condition_name_equals", "condition_option_id", "condition_option_summary",
                      "condition_expr_raw", "condition_hash", "condition_summary"):
            trimmed.pop(noise, None)
    if str(trimmed.get("condition_option_id") or "").strip().lower() == "default":
        trimmed.pop("condition_option_id", None)

    # dangerous_edge_types duplicates dangerous_rule_names on collapsed-role edges.
    if list(trimmed.get("dangerous_edge_types") or []) == list(trimmed.get("dangerous_rule_names") or []):
        trimmed.pop("dangerous_edge_types", None)

    # Further de-crowd: drop fields that duplicate the edge endpoint or are internal build
    # scaffolding, so the reader is left with who/what-permission/what-role/where.
    trimmed.pop("target_resource_id", None)     # == the edge's destination node
    trimmed.pop("target_resource_type", None)
    trimmed.pop("binding_family_id", None)       # internal grouping id
    trimmed.pop("collapsed_role_edge", None)     # internal flag
    if not bool(trimmed.get("combine_across_bindings")):
        trimmed.pop("combine_across_bindings", None)
    if str(trimmed.get("collapsed_role_name") or "") == str(trimmed.get("role_name") or ""):
        trimmed.pop("collapsed_role_name", None)
    # attached_scope_display just repeats the leaf of attached_scope_id.
    _asid = str(trimmed.get("attached_scope_id") or "")
    if _asid and str(trimmed.get("attached_scope_display") or "") == _asid.rstrip("/").rsplit("/", 1)[-1]:
        trimmed.pop("attached_scope_display", None)
    # rule_description on a collapsed-role edge is generic boilerplate; the specific
    # dangerous_rule_descriptions carries the real per-rule detail.
    if trimmed.get("dangerous_rule_descriptions") and str(trimmed.get("rule_description") or "").startswith(
        "Collapsed dangerous-path edge"
    ):
        trimmed.pop("rule_description", None)

    # De-dup fields that only restate what another field already encodes:
    #   * binding_origin == "inherited"/"direct" is derivable from the inherited flag
    #     (keep it only for the distinct "inferred" case that carries extra signal);
    #   * a *_scope_type just re-states the id prefix (organizations/ -> org, ...);
    #   * the plural *_scope_ids/_types lists are single-element echoes of the singular
    #     (or, when they hold >1 scope, the singular is the echo) -- keep exactly one;
    #   * *_scope_display repeats the leaf of *_scope_id;
    #   * empty condition_* lists and a False `conditional` flag are just noise.
    _origin = str(trimmed.get("binding_origin") or "").strip().lower()
    if _origin in {"inherited", "direct"} and _origin == ("inherited" if trimmed.get("inherited") else "direct"):
        trimmed.pop("binding_origin", None)
    for _base in ("attached_scope", "effective_scope", "source_scope"):
        _ids = trimmed.get(f"{_base}_ids")
        _types = trimmed.get(f"{_base}_types")
        if isinstance(_ids, (list, tuple)):
            if len(_ids) == 1:
                trimmed.setdefault(f"{_base}_id", _ids[0])
                if isinstance(_types, (list, tuple)) and len(_types) == 1:
                    trimmed.setdefault(f"{_base}_type", _types[0])
                trimmed.pop(f"{_base}_ids", None)
                trimmed.pop(f"{_base}_types", None)
            elif not _ids:
                trimmed.pop(f"{_base}_ids", None)
                trimmed.pop(f"{_base}_types", None)
            else:  # multiple scopes -> the list is authoritative, drop the singular echoes
                trimmed.pop(f"{_base}_id", None)
                trimmed.pop(f"{_base}_type", None)
                trimmed.pop(f"{_base}_display", None)
        _sid = str(trimmed.get(f"{_base}_id") or "")
        if _sid:
            if str(trimmed.get(f"{_base}_display") or "") == _sid.rstrip("/").rsplit("/", 1)[-1]:
                trimmed.pop(f"{_base}_display", None)
            if _scope_type_from_id(_sid) == _canonical_scope_type(str(trimmed.get(f"{_base}_type") or "")):
                trimmed.pop(f"{_base}_type", None)
    for _ck in ("condition_hashes", "condition_summaries"):
        if not (trimmed.get(_ck) or []):
            trimmed.pop(_ck, None)
    if trimmed.get("conditional") is False and not trimmed.get("condition_summaries"):
        trimmed.pop("conditional", None)

    if str(trimmed.get("binding_origin") or "").strip().lower() == "direct" and trimmed.get("inherited") is False:
        trimmed.pop("inherited", None)
    trimmed.pop("direct_attached_scope", None)
    trimmed.pop("is_convenience_member", None)
    trimmed.pop("contributing_binding_permission_map", None)
    # Also drop the flattened dotted form (contributing_binding_permission_map.<binding_id>)
    # -- the readable permission_source_summary supersedes it.
    for key in [k for k in trimmed if str(k).startswith("contributing_binding_permission_map.")]:
        trimmed.pop(key, None)
    return trimmed


def _order_export_properties(props: dict[str, Any]) -> dict[str, Any]:
    """Move boolean flags to the end of property dict for easier human scanning."""
    ordered = dict(props or {})
    non_boolean_items = [(key, value) for key, value in ordered.items() if not isinstance(value, bool)]
    boolean_items = [(key, value) for key, value in ordered.items() if isinstance(value, bool)]
    return dict(non_boolean_items + boolean_items)


def _node_kinds(node_type: str | None) -> list[str]:
    """
    Expand an internal node_type into the BloodHound `kinds` list for export.

    The OpenGraph contract requires each node to carry an ordered list of kinds with the
    most specific first and a generic base kind appended so BloodHound can render/select
    by family: principals get [<specific>, "GCPPrincipal"], resources get
    [<specific>, "GCPResource"], and an unknown/empty type degrades to ["GCPUnknown"].
    The list is capped at 3 entries. These exact tokens are an external contract -- do
    not rename them.
    """
    token = str(node_type or "").strip()
    if not token:
        return ["GCPUnknown"]

    if token in PRINCIPAL_KINDS or token.endswith("Principal") or token.startswith("Google"):
        kinds = [token]
        if token != "GCPPrincipal":
            kinds.append("GCPPrincipal")
        return kinds[:3]

    if token.startswith("GCP"):
        kinds = [token]
        if token != "GCPResource":
            kinds.append("GCPResource")
        return kinds[:3]

    return ["GCPUnknown"]


def _normalize_resourcedata_value(value: Any) -> Any:
    """Normalize arbitrary resourcedata values to stable primitives/dicts/lists."""
    if value is None:
        return None
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        token = value.strip()
        if not token:
            return None
        parsed = parse_json_value(token, default=None)
        if isinstance(parsed, (dict, list)):
            return _normalize_resourcedata_value(parsed)
        return token
    if isinstance(value, dict):
        output: dict[str, Any] = {}
        for raw_key in sorted(value.keys(), key=lambda x: str(x)):
            key = str(raw_key).strip()
            if not key:
                continue
            normalized = _normalize_resourcedata_value(value.get(raw_key))
            if normalized is not None:
                output[key] = normalized
        return output or None
    if isinstance(value, list):
        output: list[Any] = []
        for item in value:
            normalized = _normalize_resourcedata_value(item)
            if normalized is not None:
                output.append(normalized)
        return output or None
    return None


def _resource_resourcedata_from_props(raw_props: dict[str, Any]) -> dict[str, Any]:
    """Build baseline nested `resourcedata` payload from non-resourcedata properties."""
    payload: dict[str, Any] = {}
    for raw_key in sorted((raw_props or {}).keys(), key=lambda x: str(x)):
        key = str(raw_key).strip()
        if not key or key == "resourcedata" or key.startswith("resourcedata."):
            continue
        normalized = _normalize_resourcedata_value(raw_props.get(raw_key))
        if normalized is not None:
            payload[key] = normalized
    return payload


def _flatten_resourcedata_value(value: Any, *, prefix: str, output: dict[str, Any]) -> None:
    """Flatten nested resourcedata into dotted key form (resourcedata.*)."""
    if isinstance(value, dict):
        for raw_key in sorted(value.keys(), key=lambda x: str(x)):
            key = str(raw_key).strip()
            if not key:
                continue
            child_prefix = f"{prefix}.{key}" if prefix else key
            _flatten_resourcedata_value(value.get(raw_key), prefix=child_prefix, output=output)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            child_prefix = f"{prefix}.{index}" if prefix else str(index)
            _flatten_resourcedata_value(item, prefix=child_prefix, output=output)
        return
    normalized = _normalize_resourcedata_value(value)
    if normalized is not None and prefix:
        output[prefix] = normalized


def _truncate_resource_derived_export_fields(props: dict[str, Any]) -> dict[str, Any]:
    """
    Cap long resource-derived fields that were flattened into top-level
    `resourcedata.*` export keys.
    """
    output = dict(props or {})
    limit = int(RESOURCE_DERIVED_EXPORT_STRING_LIMIT)
    suffix = str(RESOURCE_DERIVED_EXPORT_TRUNCATION_SUFFIX or "")
    if limit <= 0:
        return output

    for key, value in list(output.items()):
        token = str(key or "").strip()
        if not token.startswith("resourcedata."):
            continue
        if not isinstance(value, str):
            continue
        if len(value) <= limit:
            continue
        output[key] = f"{value[:limit]}{suffix}"
    return output


def node_to_opengraph(node: OpenGraphNode) -> dict[str, Any]:
    """
    Convert an in-memory OpenGraphNode into the final BloodHound OpenGraph node JSON.

    Output shape is a HARD external contract: {"id", "kinds", "properties"}, where `id`
    is the node id verbatim, `kinds` comes from _node_kinds, and `properties` is the
    cleaned property bag (or None). Beyond shape, this applies export hygiene that the
    in-memory build deliberately defers: resource nodes get their nested `resourcedata`
    flattened to dotted `resourcedata.*` keys and long values truncated; principal/
    binding nodes drop redundant member/name fields; `objectid` is stripped; permission
    attribution is normalized; booleans are pushed to the end for readability. Changing
    the id/kinds/property keys here changes what BloodHound ingests.
    """
    raw_props = dict(node.properties or {})
    is_resource_node = str(node.node_id or "").startswith("resource:")
    if is_resource_node:
        has_flat_resourcedata = any(str(key or "").startswith("resourcedata.") for key in raw_props.keys())
        if not has_flat_resourcedata and "resourcedata" not in raw_props:
            baseline_resourcedata = _resource_resourcedata_from_props(raw_props)
            if baseline_resourcedata:
                raw_props["resourcedata"] = baseline_resourcedata
        raw_resourcedata = raw_props.get("resourcedata")
        if isinstance(raw_resourcedata, (dict, list)):
            flattened_resourcedata: dict[str, Any] = {}
            _flatten_resourcedata_value(raw_resourcedata, prefix="resourcedata", output=flattened_resourcedata)
            for key, value in flattened_resourcedata.items():
                raw_props.setdefault(key, value)
            raw_props.pop("resourcedata", None)
    props = _standardize(raw_props, flatten=True)
    if not isinstance(props, dict):
        props = {}
    if is_resource_node and str(props.get("resourcedata.status") or "").strip():
        props.pop("status", None)
    if is_resource_node:
        props = _truncate_resource_derived_export_fields(props)

    if not props.get("name"):
        props["name"] = str(raw_props.get("name") or node.node_id)

    kinds = _node_kinds(node.node_type)

    # Export hygiene for principal nodes:
    # - drop `member` when it duplicates node id
    # - drop `name` when it duplicates `display_name`
    # Keep these internally during build-time, but trim redundant output in final JSON.
    if any(kind in PRINCIPAL_KINDS for kind in kinds):
        member_value = str(props.get("member") or "").strip()
        if member_value and member_value == str(node.node_id or "").strip():
            props.pop("member", None)
        name_value = str(props.get("name") or "").strip()
        display_value = str(props.get("display_name") or "").strip()
        if name_value and display_value and name_value == display_value:
            props.pop("name", None)
    elif any(kind in IAM_BINDING_KINDS for kind in kinds):
        props.pop("member", None)
        if str(props.get("display_name") or "").strip():
            props.pop("name", None)

    props = _trim_export_properties(props, node_id=node.node_id)
    props = {k: v for k, v in props.items() if v is not None and str(k).strip().lower() != "objectid"}
    props = _order_export_properties(props)

    return {
        "id": node.node_id,
        "kinds": kinds,
        "properties": props or None,
    }


def _sanitize_edge_kind(kind: str | None) -> str:
    """Normalize edge kind to Graph-safe token (fallback: RELATED_TO)."""
    value = str(kind or "").strip()
    if not value:
        return "RELATED_TO"
    cleaned = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in value)
    cleaned = cleaned.strip("_")
    return cleaned or "RELATED_TO"


def edge_to_opengraph(edge: OpenGraphEdge) -> dict[str, Any]:
    """
    Convert an in-memory OpenGraphEdge into the final BloodHound OpenGraph edge JSON.

    Output shape is a HARD external contract:
    {"start": {match_by:"id", value:<src>}, "end": {match_by:"id", value:<dst>},
     "kind": <sanitized edge type>, "properties": <bag or None>}.
    `kind` is run through _sanitize_edge_kind so it is a Graph-safe token (alnum/_,
    falling back to RELATED_TO). Endpoints reference nodes by id, matching the ids
    emitted by node_to_opengraph.
    """
    raw_props = dict(edge.properties or {})
    if isinstance(raw_props.get("edge_inner_properties"), dict):
        merged = {"edge_category": raw_props.get("edge_category")}
        merged.update(dict(raw_props.get("edge_inner_properties") or {}))
        props = _standardize(merged, flatten=True)
    else:
        props = _standardize(raw_props, flatten=True)
    if not isinstance(props, dict):
        props = {}
    props = _trim_export_properties(props, node_id=edge.source_id)
    props = {k: v for k, v in props.items() if v is not None}
    props = _order_export_properties(props)

    return {
        "start": {"match_by": "id", "value": edge.source_id},
        "end": {"match_by": "id", "value": edge.destination_id},
        "kind": _sanitize_edge_kind(edge.edge_type),
        "properties": props or None,
    }


# persist_opengraph progress: only tick for graphs big enough that the insert loop is a
# noticeable pause, and only every N rows so the ticks themselves are cheap.
_PERSIST_PROGRESS_MIN = 5000
_PERSIST_PROGRESS_EVERY = 2000


def persist_opengraph(session, nodes: List[OpenGraphNode], edges: List[OpenGraphEdge], *, clear_existing: bool = False) -> None:
    """
    Persist generated OpenGraph nodes/edges into the workspace's SQLite backing tables.

    Writes opengraph_nodes / opengraph_edges via session.insert_data (workspace-scoped;
    upsert keyed on node_id for nodes and on (source_id, destination_id, edge_type) for
    edges). MUST run on the main thread -- DataController is single-threaded, so this is
    never called from a parallel_map/ThreadPoolExecutor worker.

    Typical use:
    - default run: append/update per node/edge key
    - with `clear_existing=True` (module `--reset`): delete this workspace's prior graph
      rows first, then re-insert -- replacing the snapshot.

    Note: this stores the in-memory build-time properties (not the export-hygiene JSON);
    re-export from the DB goes back through node_to_opengraph/edge_to_opengraph.
    """
    node_type_by_id = {node.node_id: node.node_type for node in nodes}

    if clear_existing:
        session.data_master.cursor.execute(
            'DELETE FROM "opengraph_nodes" WHERE workspace_id = ?',
            (session.workspace_id,),
        )
        session.data_master.cursor.execute(
            'DELETE FROM "opengraph_edges" WHERE workspace_id = ?',
            (session.workspace_id,),
        )
        session.data_master.conn.commit()

    # Each insert_data is one DB op under the process-wide write lock, so on a large graph these
    # loops are a multi-second (or longer) silent stretch. Emit an inline progress tick when the
    # row count is big enough to matter; stay silent for small graphs to avoid noise.
    def _persist_progress(label: str, done: int, total: int) -> None:
        if total < _PERSIST_PROGRESS_MIN:
            return
        if done % _PERSIST_PROGRESS_EVERY == 0 or done == total:
            sys.stdout.write(f"\r    persisting {label}: {done:,}/{total:,}")
            sys.stdout.flush()
            if done == total:
                sys.stdout.write("\n")
                sys.stdout.flush()

    total_nodes = len(nodes)
    for node_index, node in enumerate(nodes, 1):
        node_props = dict(node.properties or {})
        if not str(node_props.get("name") or "").strip():
            node_props["name"] = str(node_props.get("display_name") or node.node_id)
        if not str(node_props.get("display_name") or "").strip():
            node_props["display_name"] = str(node_props.get("name") or node.node_id)
        session.insert_data(
            "opengraph_nodes",
            {
                "node_id": node.node_id,
                "node_type": node.node_type,
                "name": str(node_props.get("name") or ""),
                "display_name": str(node_props.get("display_name") or ""),
                "properties_json": json.dumps(node_props, ensure_ascii=False, sort_keys=True),
            },
            if_column_matches=["node_id"],
        )
        _persist_progress("nodes", node_index, total_nodes)

    total_edges = len(edges)
    for edge_index, edge in enumerate(edges, 1):
        session.insert_data(
            "opengraph_edges",
            {
                "source_id": edge.source_id,
                "destination_id": edge.destination_id,
                "edge_type": edge.edge_type,
                "source_type": node_type_by_id.get(edge.source_id, ""),
                "destination_type": node_type_by_id.get(edge.destination_id, ""),
                "properties_json": json.dumps(edge.properties, ensure_ascii=False, sort_keys=True),
                "evidence_source": str(edge.properties.get("source") or ""),
            },
            if_column_matches=["source_id", "destination_id", "edge_type"],
        )
        _persist_progress("edges", edge_index, total_edges)
