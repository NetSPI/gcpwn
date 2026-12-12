"""End-to-end pipeline tests for --add-context token enforcement.

Each test pair verifies the same edge under two conditions:
  - no token (default): the check is skipped, edges fire on IAM binding alone
  - with token: only edges passing the confirmed-data check are emitted

Fixture data lives in tests/opengraph/fixtures/ as obfuscated JSON
(real project IDs, SA emails, cluster names replaced with test placeholders).

Run:
  python -m pytest tests/opengraph/
"""

from __future__ import annotations

from gcpwn.modules.opengraph.processing.process_og_gcpwn_data import _run_iam_bindings_stage
from gcpwn.modules.opengraph.utilities.helpers.graph.context import (
    OpenGraphBuildContext,
    OpenGraphBuildOptions,
)
from gcpwn.modules.opengraph.utilities.stage_1_principals import build_users_groups_graph

from conftest import FakeSession, _edges_of_type, load_fixture


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _run(tables: dict, *, add_context: frozenset | None = None) -> OpenGraphBuildContext:
    opts = OpenGraphBuildOptions(add_context=add_context or frozenset())
    ctx = OpenGraphBuildContext(session=FakeSession(tables), options=opts)
    build_users_groups_graph(ctx)
    _run_iam_bindings_stage(ctx)
    return ctx


# ---------------------------------------------------------------------------
# resource-metadata: GKE
#
# Fixture: 3 clusters — cluster-node-sa (custom SA), cluster-wif (WIF), cluster-plain (baseline).
# Attacker has roles/container.developer at project level.
#
# CREATE_GKE_POD_STEAL_NODE_SA has NO resource_metadata gate — the attack
# (hit metadata server, steal node SA token) works on any cluster regardless
# of which SA is attached. What the node SA can DO is downstream, not a
# pre-condition for getting the token. So the edge fires for all clusters
# with and without the resource-metadata token.
#
# EXCHANGE_KSA_TOKEN_VIA_WIF has resource_metadata: {has_workload_pool: true}
# because WIF token exchange is MECHANICALLY impossible without a WIF pool.
# ---------------------------------------------------------------------------

GKE_FIXTURE = load_fixture("resource_metadata_gke.json")
_GKE_POD_EDGE = "CREATE_GKE_POD_STEAL_NODE_SA"
_GKE_WIF_EDGE = "EXCHANGE_KSA_TOKEN_VIA_WIF"


def test_gke_pod_steal_fires_for_all_clusters_no_context():
    """Pod-steal edge fires for all 3 clusters (no token)."""
    ctx = _run(GKE_FIXTURE)
    edges = _edges_of_type(ctx, _GKE_POD_EDGE)
    assert len(edges) == 3, f"expected 3 edges, got {len(edges)}: {edges}"


def test_gke_pod_steal_fires_for_all_clusters_with_resource_metadata():
    """Pod-steal edge fires for all 3 clusters even with resource-metadata active.

    has_node_sa was removed: which SA the node runs as is irrelevant to whether
    the attack is executable. The token does not filter this edge.
    """
    ctx = _run(GKE_FIXTURE, add_context=frozenset({"resource-metadata"}))
    edges = _edges_of_type(ctx, _GKE_POD_EDGE)
    assert len(edges) == 3, f"expected 3 edges (no filter on pod-steal), got {len(edges)}: {edges}"


def test_gke_wif_no_context_fires_for_all_clusters():
    """Without resource-metadata: WIF token-exchange edge fires for all 3 clusters."""
    ctx = _run(GKE_FIXTURE)
    edges = _edges_of_type(ctx, _GKE_WIF_EDGE)
    assert len(edges) == 3, f"expected 3 edges, got {len(edges)}: {edges}"


def test_gke_wif_with_resource_metadata_filters_to_wif_cluster():
    """With resource-metadata: WIF edge only fires for the cluster with workload_pool set."""
    ctx = _run(GKE_FIXTURE, add_context=frozenset({"resource-metadata"}))
    edges = _edges_of_type(ctx, _GKE_WIF_EDGE)
    assert len(edges) == 1, f"expected 1 edge, got {len(edges)}: {edges}"
    assert any("cluster-wif" in e[2] for e in edges), (
        f"expected destination to contain 'cluster-wif', got: {[e[2] for e in edges]}"
    )


# ---------------------------------------------------------------------------
# prereq-sa: CF V1 build capability (CREATE_AND_INVOKE_CLOUDFUNCTION_V1_AS_SA)
#
# Fixture: attacker has CF create+call; build-plain SA is NOT build-capable
# (has roles/viewer, not roles/cloudbuild.builds.builder); attacker has actAs
# on both build-plain and target-sa.
#
# Without prereq-sa: combo finds build-plain as a valid actAs SA for the
#   "build SA" requirement → edge fires attacker → target-sa.
# With prereq-sa: build-plain fails is_cf_build_capable check → no valid build
#   SA → combo fails → edge does NOT fire.
# ---------------------------------------------------------------------------

CF_FIXTURE = load_fixture("prereq_sa_cf.json")
_CF_V1_EDGE = "CREATE_AND_INVOKE_CLOUDFUNCTION_V1_AS_SA"


def test_cf_v1_no_context_edge_fires_through_non_capable_build_sa():
    """Without prereq-sa: CF V1 edge fires even when build SA is not build-capable.

    Combo rules emit 2 edges per SA: combo_binding->cap_node and cap_node->SA.
    With 2 SAs (target-sa, build-plain) and no token this yields 4 edges total.
    """
    ctx = _run(CF_FIXTURE)
    edges = _edges_of_type(ctx, _CF_V1_EDGE)
    assert len(edges) == 4, f"expected 4 edges (2 per SA * 2 SAs), got {len(edges)}: {edges}"
    assert any("target-sa" in e[2] for e in edges), (
        f"expected edge to target-sa, got destinations: {[e[2] for e in edges]}"
    )


def test_cf_v1_with_prereq_sa_drops_edge_when_no_capable_build_sa():
    """With prereq-sa: CF V1 edge is suppressed when no build-capable SA is available."""
    ctx = _run(CF_FIXTURE, add_context=frozenset({"prereq-sa"}))
    edges = _edges_of_type(ctx, _CF_V1_EDGE)
    assert len(edges) == 0, (
        f"expected 0 edges (no build-capable SA), got {len(edges)}: {edges}"
    )


# ---------------------------------------------------------------------------
# target-perms: Dataflow dataflow.jobs.get (CREATE_DATAFLOW_JOB_AS_SA)
#
# Fixture: attacker has roles/dataflow.developer (jobs.create) + actAs on two
# target SAs. df-worker has a custom role DataflowWorker (dataflow.jobs.get).
# df-plain has no such permission.
#
# Without target-perms: edges to both df-worker and df-plain.
# With target-perms: edge only to df-worker.
# ---------------------------------------------------------------------------

DF_FIXTURE = load_fixture("target_perms_dataflow.json")
_DF_EDGE = "CREATE_DATAFLOW_JOB_AS_SA"


def test_dataflow_no_context_fires_to_all_target_sas():
    """Without target-perms: Dataflow edge fires to all SAs the attacker can actAs.

    Combo rules emit 2 edges per SA: combo_binding->cap_node and cap_node->SA.
    With 2 SAs (df-worker, df-plain) this yields 4 edges total.
    """
    ctx = _run(DF_FIXTURE)
    edges = _edges_of_type(ctx, _DF_EDGE)
    assert len(edges) == 4, f"expected 4 edges (2 per SA * 2 SAs), got {len(edges)}: {edges}"
    targets = {e[2] for e in edges}
    assert any("df-worker" in t for t in targets), f"df-worker missing from targets: {targets}"
    assert any("df-plain" in t for t in targets), f"df-plain missing from targets: {targets}"


def test_dataflow_with_target_perms_filters_to_sa_holding_jobs_get():
    """With target-perms: Dataflow edge only fires to the SA confirmed to hold dataflow.jobs.get.

    Combo rules emit 2 edges per SA: combo_binding->cap_node and cap_node->SA.
    After filtering to df-worker only, 2 edges remain.
    """
    ctx = _run(DF_FIXTURE, add_context=frozenset({"target-perms"}))
    edges = _edges_of_type(ctx, _DF_EDGE)
    assert len(edges) == 2, f"expected 2 edges (1 SA * 2 combo-edges), got {len(edges)}: {edges}"
    assert any("df-worker" in e[2] for e in edges), (
        f"expected destination to contain 'df-worker', got: {[e[2] for e in edges]}"
    )


# ---------------------------------------------------------------------------
# service-agent: Infra Manager non-auto-granted binding
#   (CREATE_INFRA_MANAGER_DEPLOYMENT_AS_SA)
#
# Fixture: attacker has config.deployments.create + actAs on two target SAs.
# im-target has the IM service agent (gcp-sa-config) holding
# roles/iam.serviceAccountUser on it — satisfying both the prereq-sa
# (is_im_sa_capable) and service-agent checks.
# im-plain has no IM service agent binding.
#
# Without service-agent: edges to both im-target and im-plain.
# With service-agent: edge only to im-target.
# ---------------------------------------------------------------------------

IM_FIXTURE = load_fixture("service_agent_im.json")
_IM_EDGE = "CREATE_INFRA_MANAGER_DEPLOYMENT_AS_SA"


def test_im_no_context_fires_to_all_target_sas():
    """Without service-agent: IM edge fires to all SAs the attacker can actAs.

    Combo rules emit 2 edges per SA: combo_binding->cap_node and cap_node->SA.
    With 2 SAs (im-target, im-plain) this yields 4 edges total.
    """
    ctx = _run(IM_FIXTURE)
    edges = _edges_of_type(ctx, _IM_EDGE)
    assert len(edges) == 4, f"expected 4 edges (2 per SA * 2 SAs), got {len(edges)}: {edges}"
    targets = {e[2] for e in edges}
    assert any("im-target" in t for t in targets), f"im-target missing from targets: {targets}"
    assert any("im-plain" in t for t in targets), f"im-plain missing from targets: {targets}"


def test_im_with_service_agent_filters_to_sa_with_im_binding():
    """With service-agent: IM edge only fires for the SA where the IM service agent binding was confirmed.

    Combo rules emit 2 edges per SA: combo_binding->cap_node and cap_node->SA.
    After filtering to im-target only, 2 edges remain.
    """
    ctx = _run(IM_FIXTURE, add_context=frozenset({"service-agent"}))
    edges = _edges_of_type(ctx, _IM_EDGE)
    assert len(edges) == 2, f"expected 2 edges (1 SA * 2 combo-edges), got {len(edges)}: {edges}"
    assert any("im-target" in e[2] for e in edges), (
        f"expected destination to contain 'im-target', got: {[e[2] for e in edges]}"
    )


def test_im_with_all_tokens_same_as_service_agent_alone():
    """With all tokens: same result as service-agent alone for the IM edge."""
    ctx_sa = _run(IM_FIXTURE, add_context=frozenset({"service-agent"}))
    ctx_all = _run(IM_FIXTURE, add_context=frozenset({"all"}))
    assert _edges_of_type(ctx_sa, _IM_EDGE) == _edges_of_type(ctx_all, _IM_EDGE)


# ---------------------------------------------------------------------------
# prereq-sa: CF V1 with a CAPABLE build SA (allow-through direction)
#
# Fixture: attacker has CF create+call; build-capable SA holds
# roles/cloudbuild.builds.builder at project scope (is_cf_build_capable=True);
# attacker has actAs on both build-capable and target-sa.
#
# Without prereq-sa: edge fires (same as before).
# With prereq-sa: edge STILL fires because build-capable SA passes the check.
# ---------------------------------------------------------------------------

CF_CAPABLE_FIXTURE = load_fixture("prereq_sa_cf_capable.json")


def test_cf_v1_with_prereq_sa_allows_edge_when_capable_build_sa_present():
    """With prereq-sa: CF V1 edge still fires when a build-capable SA is available.

    Combo rules emit 2 edges per SA: combo_binding->cap_node and cap_node->SA.
    The combo has two SA destinations: build-capable (build SA leg) and target-sa
    (runtime SA leg). Both fire → 4 edges total when build SA passes prereq-sa check.
    """
    ctx = _run(CF_CAPABLE_FIXTURE, add_context=frozenset({"prereq-sa"}))
    edges = _edges_of_type(ctx, _CF_V1_EDGE)
    assert len(edges) == 4, f"expected 4 edges (capable build SA + target SA, 2 each), got {len(edges)}: {edges}"
    assert any("target-sa" in e[2] for e in edges), (
        f"expected destination to contain 'target-sa', got: {[e[2] for e in edges]}"
    )
    assert any("build-capable" in e[2] for e in edges), (
        f"expected destination to contain 'build-capable', got: {[e[2] for e in edges]}"
    )


# ---------------------------------------------------------------------------
# Multi-token combo: resource-metadata + prereq-sa active simultaneously
#
# GKE pod-steal: no resource_metadata gate → fires for all clusters.
# GKE WIF: has_workload_pool gate → still filtered to 1 cluster.
# CF capable: prereq-sa allows through when build SA is capable.
# ---------------------------------------------------------------------------

def test_resource_metadata_and_prereq_sa_combo_gke_pod_steal_unfiltered():
    """resource-metadata,prereq-sa combo: pod-steal fires for all 3 (no gate on this edge)."""
    ctx = _run(GKE_FIXTURE, add_context=frozenset({"resource-metadata", "prereq-sa"}))
    edges = _edges_of_type(ctx, _GKE_POD_EDGE)
    assert len(edges) == 3, f"expected 3 edges (no filter on pod-steal), got {len(edges)}: {edges}"


def test_resource_metadata_and_prereq_sa_combo_gke_wif_filtered():
    """resource-metadata,prereq-sa combo: WIF edge still filters to WIF-enabled cluster."""
    ctx = _run(GKE_FIXTURE, add_context=frozenset({"resource-metadata", "prereq-sa"}))
    edges = _edges_of_type(ctx, _GKE_WIF_EDGE)
    assert len(edges) == 1, f"expected 1 edge (WIF cluster only), got {len(edges)}: {edges}"
    assert any("cluster-wif" in e[2] for e in edges), (
        f"expected destination to contain 'cluster-wif', got: {[e[2] for e in edges]}"
    )


def test_resource_metadata_and_prereq_sa_combo_cf_allowed():
    """resource-metadata,prereq-sa combo: CF V1 edge still fires when build SA is capable.

    Both tokens active: prereq-sa sees build-capable and passes. 4 edges fire.
    """
    ctx = _run(CF_CAPABLE_FIXTURE, add_context=frozenset({"resource-metadata", "prereq-sa"}))
    edges = _edges_of_type(ctx, _CF_V1_EDGE)
    assert len(edges) == 4, (
        f"expected 4 edges (capable build SA allowed), got {len(edges)}: {edges}"
    )


# ---------------------------------------------------------------------------
# GKE with 'all' token
# ---------------------------------------------------------------------------

def test_gke_with_all_tokens_pod_steal_unfiltered():
    """With all tokens: pod-steal edge fires for all 3 clusters (no gate exists for this edge)."""
    ctx = _run(GKE_FIXTURE, add_context=frozenset({"all"}))
    edges = _edges_of_type(ctx, _GKE_POD_EDGE)
    assert len(edges) == 3, f"expected 3 edges (no filter on pod-steal), got {len(edges)}: {edges}"


def test_gke_with_all_tokens_wif_filtered():
    """With all tokens: WIF edge only fires for the cluster with workload_pool set."""
    ctx = _run(GKE_FIXTURE, add_context=frozenset({"all"}))
    edges = _edges_of_type(ctx, _GKE_WIF_EDGE)
    assert len(edges) == 1, f"expected 1 edge with all tokens, got {len(edges)}: {edges}"
    assert any("cluster-wif" in e[2] for e in edges)
