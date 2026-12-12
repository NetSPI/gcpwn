"""Text-based attack-path analysis over an exported OpenGraph JSON graph.

BloodHound's UI struggles with very large graphs, so this module answers the same
questions offline, PMapper-style: given the JSON that ``process_og_gcpwn_data``
already emits, who can reach a privileged role, a service account, or a resource
-- reported shortest path first.

It is a pure consumer: it reads the exported JSON and never re-derives or mutates
the graph, so the BloodHound output contract is untouched.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gcpwn.core.console import UtilityTools


def _progress(message: str, *, newline: bool = False) -> None:
    """Write a status line to STDERR so it is visible during long runs without ever
    corrupting --json stdout (which must stay a single parseable document). Inline by
    default (\\r); pass newline=True to finish the line."""
    sys.stderr.write(("\r" + message) if not newline else (message + "\n"))
    sys.stderr.flush()
from gcpwn.modules.opengraph.utilities.helpers.pathfinding.model import BASIC_ROLE_RANK, AttackGraph
from gcpwn.modules.opengraph.utilities.helpers.pathfinding.render import (
    describe_target,
    hop_count,
    paths_to_json,
    render_report,
)
from gcpwn.modules.opengraph.utilities.helpers.pathfinding.search import (
    enumerate_paths,
    path_signature,
    resolve_targets,
    shortest_paths,
)

# With no target selector, report the two roles that matter most to a defender.
DEFAULT_ROLES = ("roles/owner", "roles/editor")


def _split_csv(values: list[str] | None) -> list[str]:
    """Flatten repeated and comma-separated flag values into one list."""
    out: list[str] = []
    for value in values or []:
        out.extend(part.strip() for part in str(value).split(",") if part.strip())
    return out


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Find and print attack paths through an exported OpenGraph JSON graph",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--graph-json",
        required=True,
        help="Path to the exported OpenGraph JSON file, or a directory of split-JSON parts",
    )

    targets = parser.add_argument_group("Target selection (default: roles/owner + roles/editor)")
    targets.add_argument("--to-role", action="append", help="Target a role, e.g. roles/owner (repeatable, comma-separated)")
    targets.add_argument("--to-sa", action="append", help="Target service accounts matching this substring (repeatable)")
    targets.add_argument("--to-kind", action="append", help="Target every node of this kind, e.g. GCPBucket (repeatable)")
    targets.add_argument("--to-node", action="append", help="Target a node by id or substring (exact match first, then case-insensitive substring; repeatable)")
    targets.add_argument(
        "--to-any",
        action="store_true",
        help=(
            "Target every privilege endpoint in the graph (all role bindings + all service accounts). "
            "In default (shortest-path) mode each principal shows one path to the nearest endpoint; "
            "add --all-paths to enumerate every reachable privilege."
        ),
    )
    targets.add_argument(
        "--at-scope",
        help=(
            "Restrict targets to a scope and everything under it, e.g. "
            "projects/my-proj, folders/123, organizations/456 (the bare id my-proj "
            "or a project number also work). Combine with --to-role/--to-kind/--to-sa "
            "for a focused query like 'all ways to reach roles/owner on projects/my-proj'."
        ),
    )
    targets.add_argument(
        "--exact-scope",
        action="store_true",
        help=(
            "With --at-scope, match ONLY targets whose OWN scope is exactly that scope, not "
            "grants/resources inherited into descendants. E.g. --to-role roles/owner "
            "--at-scope organizations/456 --exact-scope finds owner ON the org itself, not owner "
            "inherited down into its folders/projects. No effect without --at-scope."
        ),
    )

    sources = parser.add_argument_group("Source selection")
    sources.add_argument(
        "--from",
        dest="from_principals",
        action="append",
        help="Only start paths at principals matching this substring (default: every principal)",
    )

    search = parser.add_argument_group("Search behaviour")
    search.add_argument(
        "--all-paths",
        action="store_true",
        help="Enumerate every path, not just the shortest one per principal (slower)",
    )
    search.add_argument("--max-depth", type=int, default=0, help="Max hops to follow (default: 12 shortest / 8 all-paths)")
    search.add_argument("--max-paths", type=int, default=500, help="Cap on paths reported in --all-paths mode (default: 500)")
    search.add_argument(
        "--max-expansions",
        type=int,
        default=400_000,
        help="Search budget for --all-paths mode (default: 400000)",
    )
    search.add_argument(
        "--include-containment",
        action="store_true",
        help="Also follow ExistsInProject (project -> contained resource); greatly increases path counts",
    )
    search.add_argument(
        "--exclude-service-agents",
        action="store_true",
        help="Skip Google-managed service agents as path sources (cuts a lot of expected-by-design noise)",
    )
    search.add_argument(
        "--exclude-conditional",
        action="store_true",
        help=(
            "Skip IAM-condition-scoped edges during traversal. Conditions are not CEL-evaluated, "
            "so a conditionally-scoped grant is modeled as unconditional (a potential over-grant); "
            "this drops those edges. They remain in the graph and are included by default."
        ),
    )
    search.add_argument(
        "--exclude-node",
        action="append",
        help=(
            "Exclude any path that contains a node whose id matches this substring (repeatable, "
            "comma-separated; case-insensitive). The matched nodes are treated as absent from the "
            "graph — no reported path starts at, ends at, or passes through them. Use it to drop a "
            "noisy principal/SA (e.g. a break-glass account) or a known-benign pivot."
        ),
    )
    search.add_argument(
        "--no-direct",
        action="store_true",
        help="Exclude paths where the principal directly holds the IAM binding (hop count == 0); show only privilege-escalation paths",
    )
    search.add_argument(
        "--upgrade-only",
        action="store_true",
        help=(
            "When targeting a basic role (roles/owner, roles/editor, roles/viewer), exclude paths "
            "where the source already holds a basic role of equal or higher privilege. "
            "Only meaningful with --to-role; other target types are unaffected."
        ),
    )

    output = parser.add_argument_group("Output")
    output.add_argument(
        "--expanded",
        action="store_true",
        help="Show every raw node and edge including binding/CAP plumbing nodes (default: logical-hop collapsed view)",
    )
    output.add_argument(
        "--summary",
        action="store_true",
        help="Print only the per-target rollup (shortest hops / principals / paths), no individual paths",
    )
    output.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON instead of text")
    output.add_argument("--output", help="Write the report to this file instead of stdout")
    output.add_argument("--list-targets", action="store_true", help="List the nodes the target selector matched, then exit")
    output.add_argument("--stats", action="store_true", help="Print graph configuration and edge-kind histogram, then exit")
    output.add_argument("-v", "--debug", action="store_true", help="Verbose output")
    return parser


def run_module(user_args, session):
    args = _build_parser().parse_args(user_args)

    _progress(f"[*] Loading graph from {args.graph_json} ...", newline=True)
    try:
        graph = AttackGraph.from_path(args.graph_json)
    except (FileNotFoundError, ValueError) as exc:
        sys.stderr.write(f"[X] {exc}\n") if args.as_json else print(f"{UtilityTools.RED}[X] {exc}{UtilityTools.RESET}")
        return -1
    except Exception as exc:
        msg = f"[X] Failed to parse graph JSON: {type(exc).__name__}: {exc}"
        sys.stderr.write(f"{msg}\n") if args.as_json else print(f"{UtilityTools.RED}{msg}{UtilityTools.RESET}")
        if args.debug:
            raise
        return -1

    config = graph.config_summary()
    _progress(
        f"[*] Loaded graph: {config['nodes']:,} nodes, {config['edges']:,} edges"
        f"{' (inheritance-expanded)' if config.get('inheritance_expanded') else ''}.",
        newline=True,
    )

    if args.stats:
        print(f"\nGraph: {args.graph_json}")
        print(f"  Nodes: {config['nodes']}   Edges: {config['edges']}")
        print(f"  Inheritance expanded         : {config['inheritance_expanded']}")
        print(f"  Conditional bindings present : {config['conditional_bindings']}")
        print(f"  Deny policies present        : {config['deny_policies']}")
        print(f"  Cross-project actAs observed : {config['cross_project_actas']}")
        for pair in config["cross_project_actas_pairs"]:
            print(f"      {pair}")
        print(f"  Principals / bindings        : {config['principal_count']} / {config['binding_count']}")
        print("\n  Node kinds:")
        for kind, count in config["top_node_kinds"]:
            print(f"    {count:6}  {kind}")
        print("\n  Edge kinds:")
        for kind, count in config["edge_kind_counts"]:
            print(f"    {count:6}  {kind}")
        return 1

    roles = _split_csv(args.to_role)
    service_accounts = _split_csv(args.to_sa)
    kinds = _split_csv(args.to_kind)
    node_ids = _split_csv(args.to_node)
    to_any = getattr(args, "to_any", False)
    if not (roles or service_accounts or kinds or node_ids or to_any):
        roles = list(DEFAULT_ROLES)
        # Not printed in --json mode: stdout must be parseable as a single JSON
        # document, and query.description in the payload already records the default.
        if not args.as_json:
            print(f"[*] No target selector given; defaulting to {', '.join(roles)}")

    target_set = resolve_targets(
        graph,
        roles=roles,
        service_accounts=service_accounts,
        kinds=kinds,
        node_ids=node_ids,
        scope=args.at_scope,
        scope_exact=bool(getattr(args, "exact_scope", False)),
        to_any=to_any,
    )

    # Targeting a BASIC role (owner/editor/viewer) at a scope: also include principals who can
    # SET that scope's IAM (setIamPolicy / policy-binding) and so grant themselves the role --
    # otherwise --to-role roles/owner only finds DIRECT owner holders, missing the setIamPolicy
    # route to effectively becoming owner. (ROLE_EDITOR is excluded: editor cannot grant owner.)
    iam_control_targets: set[str] = set()
    iam_control_note = ""

    def _basic_norm(raw: str) -> str | None:
        low = raw.strip().lower()
        if low in BASIC_ROLE_RANK:
            return low
        guess = "roles/" + low.rsplit("/", 1)[-1]
        return guess if guess in BASIC_ROLE_RANK else None

    if roles and any(_basic_norm(r) for r in roles):
        _iam_control = graph.iam_control_sources(
            scope=args.at_scope, exact=bool(getattr(args, "exact_scope", False))
        )
        _added = _iam_control - target_set.node_ids
        if _added:
            target_set.node_ids |= _added
            iam_control_targets = set(_added)
            _basic_queried = [b for b in (_basic_norm(r) for r in roles) if b]
            _role_phrase = " / ".join(dict.fromkeys(_basic_queried)) or "the queried role"
            iam_control_note = (
                f"can set this scope's IAM policy, thus able to grant themselves "
                f"{_role_phrase} (or any role)"
            )
            target_set.description += " +iam-control"
            _progress(
                f"[*] --to-role (basic role): also targeting {len(_added):,} binding(s) that can set "
                f"the scope's IAM (setIamPolicy / policy-binding = can grant the role).",
                newline=True,
            )

    if args.list_targets:
        print(f"\n[*] Target selector: {target_set.description}")
        print(f"[*] Matched {len(target_set.node_ids)} node(s):\n")
        for node_id in sorted(target_set.node_ids):
            print(f"  {describe_target(graph, node_id)}")
            print(f"      id: {node_id}")
        return 1

    if not target_set.node_ids:
        _no_targets_msg = (
            f"[!] Target selector matched no nodes "
            f"({target_set.description}). Use --list-targets or --stats to explore the graph."
        )
        _scope_msg = (
            f"[!] --at-scope '{args.at_scope}' matched no scope. It must be the "
            f"project/folder/org ID or NUMBER (e.g. 'my-proj', 'projects/my-proj', '123456789', "
            f"'folders/123'), not the display name. Watch the spelling: 'projects/' is plural."
        ) if args.at_scope else ""
        if args.as_json:
            sys.stderr.write(_no_targets_msg + "\n")
            if _scope_msg:
                sys.stderr.write(_scope_msg + "\n")
        else:
            print(f"{UtilityTools.YELLOW}{_no_targets_msg}{UtilityTools.RESET}")
            if _scope_msg:
                print(f"{UtilityTools.YELLOW}{_scope_msg}{UtilityTools.RESET}")
        return -1

    sources = None
    if args.from_principals:
        needles = [value.lower() for value in _split_csv(args.from_principals)]
        sources = [
            node_id
            for node_id in graph.principals()
            if any(needle in node_id.lower() for needle in needles)
        ]
        if not sources:
            _msg = "[!] --from matched no principals in this graph."
            sys.stderr.write(_msg + "\n") if args.as_json else print(f"{UtilityTools.YELLOW}{_msg}{UtilityTools.RESET}")
            return -1
        if to_any:
            # Prevent trivial self-paths: the BFS skips any source that is also
            # a target (dist==0). With --to-any, SA sources appear in both sets,
            # so remove the sources from the target set.  Paths FROM them TO
            # other SA/binding nodes are still found normally.
            target_set.node_ids -= set(sources)

    excluded_nodes: frozenset[str] = frozenset()
    if args.exclude_node:
        needles = [value.lower() for value in _split_csv(args.exclude_node)]
        excluded_nodes = frozenset(
            node_id for node_id in graph.nodes if any(needle in node_id.lower() for needle in needles)
        )
        _progress(
            f"[*] Excluding {len(excluded_nodes):,} node(s) matching {needles} from all paths.",
            newline=True,
        )

    truncated = False
    if args.all_paths:
        max_depth = args.max_depth or 8
        _progress(
            f"[*] Enumerating all paths to {len(target_set.node_ids):,} target(s) "
            f"(max_depth={max_depth}, max_paths={args.max_paths:,}, budget={args.max_expansions:,} expansions)...",
            newline=True,
        )

        def _search_progress(expansions: int, budget: int, found: int) -> None:
            _progress(
                f"    searching: {expansions:,}/{budget:,} expansions, {found:,} path(s) found"
            )

        paths, truncated = enumerate_paths(
            graph,
            target_set.node_ids,
            sources=sources,
            include_containment=args.include_containment,
            max_depth=max_depth,
            max_paths=args.max_paths,
            max_expansions=args.max_expansions,
            exclude_service_agents=args.exclude_service_agents,
            exclude_conditional=args.exclude_conditional,
            excluded_nodes=excluded_nodes,
            progress_callback=_search_progress,
        )
        _progress(f"[*] Path search complete: {len(paths):,} raw path(s) found.", newline=True)
        # Raw walks differing only in which binding carried the same role at the
        # same scope are one finding to a human -- keep the first (shortest).
        seen: set[tuple] = set()
        deduped = []
        for path in paths:
            signature = path_signature(graph, path)
            if signature in seen:
                continue
            seen.add(signature)
            deduped.append(path)
        paths = deduped
        mode = "all-paths"
    else:
        max_depth = args.max_depth or 12
        _progress(
            f"[*] Finding shortest path per principal to {len(target_set.node_ids):,} target(s) "
            f"(max_depth={max_depth})...",
            newline=True,
        )
        paths = shortest_paths(
            graph,
            target_set.node_ids,
            sources=sources,
            include_containment=args.include_containment,
            max_depth=max_depth,
            exclude_service_agents=args.exclude_service_agents,
            exclude_conditional=args.exclude_conditional,
            excluded_nodes=excluded_nodes,
        )
        _progress(f"[*] Path search complete: {len(paths):,} path(s) found.", newline=True)
        mode = "shortest-path per principal"

    if args.no_direct:
        before = len(paths)
        # Drop paths where the principal directly holds the TARGET role (hop 0). Exception: a hop-0
        # path onto an IAM-control binding (added for a basic-role query) is NOT a direct hold of the
        # role -- it's "principal can set the scope's IAM -> escalate to the role", which is exactly
        # the escalation --no-direct wants to surface. Keep those.
        paths = [
            p for p in paths
            if hop_count(graph, p) > 0 or (p.nodes and p.nodes[-1] in iam_control_targets)
        ]
        if not args.as_json:
            removed = before - len(paths)
            if removed:
                print(f"[*] --no-direct: removed {removed} direct path(s) (principal holds the role binding with no priv-esc hops)")

    if args.upgrade_only:
        before = len(paths)

        def _project_of_scope(scope: str | None) -> str | None:
            if not scope:
                return None
            s = scope.strip().lower()
            if s.startswith("projects/"):
                return "projects/" + s[len("projects/"):].split("/")[0]
            return None

        def _is_upgrade(path) -> bool:
            target_role = graph.role_of_binding(path.target) if graph.is_binding(path.target) else None
            if target_role not in BASIC_ROLE_RANK:
                return True  # not a basic-role target; don't filter
            target_rank = BASIC_ROLE_RANK[target_role]
            target_project = _project_of_scope(graph.scope_of_binding(path.target))
            for held_role, held_scope in graph.basic_roles_held(path.source):
                held_rank = BASIC_ROLE_RANK.get(held_role, 0)
                # Only suppress when source has a STRICTLY higher rank in the same project.
                # Same-rank same-project is kept (different identity gaining that role is interesting).
                # Cross-project is always kept.
                if held_rank > target_rank and target_project and _project_of_scope(held_scope) == target_project:
                    return False
            return True

        paths = [p for p in paths if _is_upgrade(p)]
        if not args.as_json:
            removed = before - len(paths)
            if removed:
                print(
                    f"[*] --upgrade-only: removed {removed} path(s) where the source already holds "
                    f"a basic role of equal or higher privilege than the target"
                )

    query = {
        "description": target_set.description,
        "target_count": len(target_set.node_ids),
        "mode": mode,
        "max_depth": max_depth,
        "max_paths": args.max_paths if args.all_paths else None,
        "include_containment": bool(args.include_containment),
        "exclude_service_agents": bool(args.exclude_service_agents),
        "no_direct": bool(args.no_direct),
        "upgrade_only": bool(args.upgrade_only),
        "truncated": truncated,
    }

    if args.as_json:
        # Apply the same display cap as the text report so the two agree on the path set;
        # paths_total/paths_truncated in the JSON disclose when more exist.
        report = paths_to_json(graph, paths, config=config, query=query, detail_limit=args.max_paths)
    else:
        report = render_report(
            graph,
            paths,
            config=config,
            query=query,
            expand=bool(args.expanded),
            truncated=truncated,
            detail_limit=args.max_paths,
            summary_only=args.summary,
            iam_control_targets=frozenset(iam_control_targets),
            iam_control_note=iam_control_note,
        )

    if args.output:
        destination = Path(args.output).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(report + "\n", encoding="utf-8")
        # In --json mode stdout must stay clean; the write confirmation goes to stderr.
        _wrote_msg = f"[*] Wrote {len(paths)} path(s) to {destination}"
        if args.as_json:
            sys.stderr.write(_wrote_msg + "\n")
        else:
            print(f"{UtilityTools.GREEN}{_wrote_msg}{UtilityTools.RESET}")
    else:
        print(report)

    return 1
