![GCPwnLogo](https://github.com/user-attachments/assets/1ad93c63-37f2-42fd-95e9-ec05966cb6b2)

[![PyPI](https://img.shields.io/pypi/v/gcpwn)](https://pypi.org/project/gcpwn/)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](./LICENSE)
[![Stars](https://img.shields.io/github/stars/NetSPI/gcpwn.svg)](https://github.com/NetSPI/gcpwn/stargazers)
[![Forks](https://img.shields.io/github/forks/NetSPI/gcpwn.svg)](https://github.com/NetSPI/gcpwn/network)
[![Issues](https://img.shields.io/github/issues/NetSPI/gcpwn.svg)](https://github.com/NetSPI/gcpwn/issues)

# GCPwn

## Table of Contents

- [Overview](#overview)
- [Documentation](#documentation)
- [Installation TLDR](#installation-tldr)
- [First-Run TLDR](#first-run-tldr)
- [Exploit Module TLDR](#exploit-module-tldr)
- [OpenGraph TLDR](#opengraph-tldr)
  - [Text-Based Attack Path Analysis TLDR](#text-based-attack-path-analysis-tldr)
  - [OpenGraph Node Customize TLDR](#opengraph-node-customize-tldr)
  - [Adding Your Own Edges TLDR](#adding-your-own-edges-tldr)
  - [OpenGraph Cypher TLDR](#opengraph-cypher-tldr)
- [Module/Data Output TLDR](#moduledata-output-tldr)
- [Audit / Logging TLDR](#audit--logging-tldr)
- [Dependency Inventory](#dependency-inventory)
- [Repository Layout](#repository-layout)
- [About](#about)

## Overview

> In the spirit of transparency: parts of this project and documentation were developed with LLM coding assistance. Review code and behavior in your environment before operational use. Ideally the dependency summary at the end of the README and explanations throughout should be enough to meet and verify your operational needs.

GCPwn (G-C-pwn) is a Google Cloud offensive security assessment framework built for workspace-driven credential handling, service enumeration, artifact collection, and graph-based attack-path analysis. It also supports limited Google Workspace enumeration at this time.

It is designed as a one-stop shop for three primary workflows:

- **Reconnaissance and Enumeration:** Use success/fail API behavior tracked in the background, explicit `testIamPermissions` calls, and IAM binding analysis to understand effective permissions from clear-box (probably a config audit) to opaque scenarios (finding creds during a pentest). Export data in JSON/CSV/Excel formats, download artifacts as they are found (for example, Artifact Registry Python packages), and run broad discovery with `enum_all` and download data throughout with the `--download` flag.
- **Exploitation:** Execute pre-packaged exploit workflows for blue-team validation and professional penetration-testing exercises.
- **Graphing and OpenGraph:** Convert collected data into OpenGraph output for BloodHound-style analysis (see below). By default, graphing focuses on selected privilege-escalation edges and can be expanded with more verbose output, inheritance evaluation, and multi-permission edge logic.

> **Disclaimer:** Use this tool only in systems, projects, and environments you own or are explicitly authorized to assess. Unauthorized use may violate law, policy, or terms of service.


## Documentation

Full documentation is in the [GitHub Wiki](https://github.com/NetSPI/gcpwn/wiki). Additional project docs: `CONTRIBUTING.md`, `ROADMAP.md`, `LICENSE`.

## Installation TLDR

Non-Google dependencies are kept minimal to ease enterprise install approval. `prettytable` and `xlsxwriter` are optional extras.

### Option 1: Local Git Clone Install

```bash
git clone https://github.com/NetSPI/gcpwn.git
cd gcpwn
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt          # base install
pip install prettytable==3.18.0          # optional: table output
pip install xlsxwriter==3.2.9            # optional: Excel export
python -m gcpwn
```

### Option 2: Pip Install (PyPI)

```bash
pip3 install gcpwn
```

If you want optional table rendering (table std output option in configs) and/or Excel export support (`data export excel` option):

```bash
pip3 install "gcpwn[table]"
pip3 install "gcpwn[excel]"
# both extras
pip3 install "gcpwn[table,excel]"
```

Run the tool:

```bash
gcpwn        # or: python -m gcpwn
```

### Option 3: Release Download

Download a release binary from GitHub Releases: https://github.com/NetSPI/gcpwn/releases

### Option 4: Docker

```bash
docker build -t gcpwn .
docker run --rm -it gcpwn
```

Build with optional extras (if you want table rendering and/or Excel export available in the container):

```bash
# prettytable extra
docker build --build-arg GCPWN_EXTRAS=table -t gcpwn .

# xlsxwriter extra
docker build --build-arg GCPWN_EXTRAS=excel -t gcpwn .

# both extras
docker build --build-arg GCPWN_EXTRAS=table,excel -t gcpwn .
```

If you want local persistence for DB/output between runs, mount volumes:

```bash
docker run --rm -it \
  -v "$(pwd)/databases:/opt/gcpwn/databases" \
  -v "$(pwd)/gcpwn_output:/opt/gcpwn/gcpwn_output" \
  gcpwn
```

## First-Run TLDR

1. Start the program (see Installation above), create/select a workspace, and load credentials (user/service/OAuth token). If you are using `gcloud` ADC, you may need to run `gcloud config set project <PROJECT_ID>` first.

### GCP Enumeration

```bash
# Minimal: enumerate resources only (no testIamPermissions or downloads)
modules run enum_gcp

# Common: add --iam to run testIamPermissions on supported resources
modules run enum_gcp --iam

# Speed flags (can combine):
# --filter-enabled-services: probe each project's enabled APIs first, skip disabled ones
# --parallel-services N: enumerate N services concurrently (default 1 = sequential)
modules run enum_gcp --iam --filter-enabled-services --parallel-services 4

# Downloads:
# --download: pull everything (buckets, secrets, function source, Cloud Run env, etc.)
# --download <token>: pull one type only (buckets, secrets, metadata, cloudrun_revision_env, ...)
# --dont-download <tokens>: pull everything except the listed types (comma-separated)
# --download-timeout <seconds>: cap per-unit download time
modules run enum_gcp --iam --download
modules run enum_gcp --iam --download buckets
modules run enum_gcp --iam --download --dont-download buckets,secrets --download-timeout 120

# Full permission sweep: includes 10,000+ org/folder/project perms in batches (slow)
modules run enum_gcp --iam --all-permissions --download

# Target specific services only (comma/space separated; see -h / --list-modules)
modules run enum_gcp --modules storage,iam gke

# Skip re-enumerating the project/folder/org hierarchy if already cached
modules run enum_gcp --iam --no-enum-resources
```

2. Review what was collected. Downloaded artifacts land under `gcpwn_output/` by default.

```bash
# Export all collected data (CSV/JSON base install; Excel requires optional xlsxwriter extra)
data export csv
data export json
data export excel

# Review permissions discovered via testIamPermissions (--csv avoids terminal truncation)
creds info
creds info --csv

# Build IAM summaries
modules run process_gcp_iam_bindings

# Build BloodHound graph JSON (see OpenGraph TLDR below)
modules run process_og_gcpwn_data --expand-inherited --reset --out output.json
```

### Google Workspace Enumeration

Enumerates users, groups, admin roles, OUs, domains, devices, and OAuth grants. Requires Workspace admin credentials, or a service account with domain-wide delegation — pass `--impersonate admin@yourdomain.com` (or set it once with `configs set workspace_admin_subject`).

```bash
# Workspace only
modules run enum_google_workspace --impersonate admin@yourdomain.com

# GCP + Workspace in one pass
modules run enum_all --iam --parallel-services 3

# Also pull Google Drive file content (beta — treat as experimental)
modules run enum_all --iam --parallel-services 3 --download-google-drive
```

## Exploit Module TLDR

GCPwn ships exploit modules covering single-permission token theft, multi-permission SA impersonation, and IAM manipulation. All use the same invocation pattern — `--module <name>` from the shell, or `modules run <name>` in the REPL. Pass `-h` to any module for the full flag list.

```bash
# Single-permission: mint a short-lived OAuth2 token for a target SA
# (requires iam.serviceAccounts.getAccessToken)
modules run exploit_generate_access_token \
  --target-sa TARGET_SA_EMAIL

# Single-permission: grant any IAM role on any supported resource
# (requires <resource>.setIamPolicy)
modules run exploit_gcp_setiampolicy \
  --service project --project-id PROJECT_ID \
  --member user:attacker@example.com --role roles/owner

# Multi-permission: create a Cloud Scheduler job that runs as a privileged SA
# (requires cloudscheduler.jobs.create + iam.serviceAccounts.actAs)
modules run exploit_cloudscheduler_job \
  --target-sa TARGET_SA_EMAIL --action make-admin --cleanup

# Multi-permission: set up WIF to exchange an external OIDC token for a full OAuth2 token
# (requires iam.workloadIdentityPools.create + workloadIdentityPoolProviders.create
#  + iam.serviceAccounts.setIamPolicy)
modules run exploit_wif_impersonation \
  --mode setup --target-sa TARGET_SA_EMAIL \
  --provider-type google --restrict-to-caller
```

See the [Exploit Module Reference](https://github.com/NetSPI/gcpwn/wiki/Exploit-Module-Reference) for the complete module list, all flag options, and native `gcloud` equivalents.

---

## OpenGraph TLDR

By default, OpenGraph only graphs edges and related resource edges tied to privilege escalation paths. The default OpenGraph escalation-rule allowlist lives in `gcpwn/mappings/og_defined_edges.json`. Review the wiki for explanations of the available flags, but the best option is usually the following:
```bash
modules run process_og_gcpwn_data --expand-inherited --reset --out Bloodhound_Output.json
```

### Graphing Strategy

You might notice edges go to `role@location` instead of going directly to the project. This preserves authorization fidelity in the graph. If User A has `compute.admin` on Project A and User B has `storage.admin` on Project A, drawing both users directly to Project A and then Project A to all resources would incorrectly imply both users can reach the same resources when User A can only get to compute and User B can only get to storage. The correct model is to route each user through their specific role binding node at that location, and only then fan out to resources that role can actually affect.

Incorrect method (over-broad reach):

```text
User A --> Project A --> Compute & Storage
User B --> Project A --> Compute & Storage
```

Correct method (binding-scoped reach):

```text
User A --> compute_admin@project:A --> Compute Resources in Project A
User B --> storage_admin@project:A --> Storage Resources in Project A
```

![OpenGraph example graph](images/Opengraph_Example.png)

Generate OpenGraph JSON:

```bash
# General-purpose command for most use cases — see optional flags below for granular control
# output.json then feeds into text-based pathfinding or BloodHound depending on your use case
modules run process_og_gcpwn_data --expand-inherited --reset --out output.json
[*] Step 1: users_groups      +92 nodes, +0 edges
[*] Step 2: iam_bindings      +109 nodes, +201 edges
[*] Step 3: inferred_perms    +2 nodes, +2 edges
[*] Step 4: resource_expansion +63 nodes, +62 edges
[*] OpenGraph generation complete. Nodes: 171 | Edges: 235
[*] Saved graph JSON to output.json
```

Then import `output.json` into [BloodHound CE](https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart).

Optional flags:

- `--include-all`: include broader relationship output that might not be a direct privilege-escalation path (for example, a binding that exists but is not a direct avenue to escalate privileges).
- `--expand-inherited`: expand inherited IAM scope relationships.
- `--reset`: clear prior OpenGraph DB state before generation.
- `--add-context [TOKEN[,TOKEN...]]`: by default all context checks are off — edges fire whenever the IAM binding exists, without requiring that related resource metadata or service agent data was actually collected. Use `--add-context` to opt in to stricter filtering when you ran a full enum and want fewer false positives. Bare `--add-context` enables everything (same as `all`). Tokens can be combined with commas.

  | Token | Description | Attacker scenario |
  |---|---|---|
  | `resource-metadata` | Resource must have a confirmed mechanical property that makes the attack physically possible | You have `container.serviceAccounts.createToken` on a project with 10 GKE clusters. Without this token, `EXCHANGE_KSA_TOKEN_VIA_WIF` fires to every cluster — but WIF token exchange requires calling the STS API with a cluster-scoped OIDC token, which only works if the cluster actually has a WIF pool configured. With it, the edge only fires for clusters where `enum_gke` confirmed `workload_pool` is set. |
  | `prereq-sa` | A prerequisite SA must have confirmed capability from enumeration | Cloud Functions V1 deploy is a two-SA attack: you need `actAs` on **both** the target SA and a Cloud Build SA that actually holds the `cloudbuild.builds.create` permission. Without this token the edge fires as long as you have `actAs` on the target — even if the build SA was never found or is capability-less. With it, the edge is suppressed unless a capable build SA was confirmed in IAM enumeration. |
  | `target-perms` | Target SA must hold a specific permission confirmed by enumeration | Dataflow job impersonation requires the worker SA to call the Dataflow API during initialisation (`dataflow.jobs.get`). Without this token the edge fires to every SA you can `actAs`. With it, it only fires to SAs where IAM enumeration confirmed `dataflow.jobs.get` — either via a bound role or via `testIamPermissions`. |
  | `service-agent` | GCP-managed service agent must have an explicit IAM binding confirmed by enumeration | Infrastructure Manager and Apigee require their service agent to hold `roles/iam.serviceAccountUser` on the target SA before they can impersonate it — GCP does **not** auto-grant this. Without this token, `config.admin` → target SA edges fire for every SA you can reach. With it, the edge only fires to SAs where the IM service agent (`service-<project-num>@gcp-sa-config.iam.gserviceaccount.com`) was confirmed to have that binding in IAM enumeration. |
  | `all` | All four checks above | Use after a full `enum_all` run when you want the most accurate attack graph with minimal false positives. |

  ```bash
  # Default — no context checks, maximum edge coverage (may include false positives)
  modules run process_og_gcpwn_data --expand-inherited --reset --out output.json

  # You ran a full enum with --iam; enable all checks for the most accurate graph
  modules run process_og_gcpwn_data --expand-inherited --reset --out output.json \
    --add-context all
  # (same as bare --add-context)
  modules run process_og_gcpwn_data --expand-inherited --reset --out output.json \
    --add-context

  # Partial: resource + target-perms only (useful when you have full enum but
  # Cloud Build SA capability wasn't collected and IM isn't in scope)
  modules run process_og_gcpwn_data --expand-inherited --reset --out output.json \
    --add-context resource-metadata,target-perms
  ```

  See [OpenGraph Context Checks](https://github.com/NetSPI/gcpwn/wiki/OpenGraph-Context-Checks) in the wiki for the full list of edges that use each check.

### Text-Based Attack Path Analysis TLDR

If BloodHound is unavailable or the graph is too large to navigate visually, `process_og_attack_paths` runs PMapper-style text pathfinding directly over the exported OpenGraph JSON. Pass `--graph-json` pointing at your exported file or directory.

Find all principals that can reach `roles/owner`:

```bash
# collapsed (default) — one line per logical hop, roles shown inline via (via ...)
modules run process_og_attack_paths --graph-json output.json --to-role roles/owner

# --expanded — every raw node and edge shown (IAM binding + capability nodes)
modules run process_og_attack_paths --graph-json output.json --to-role roles/owner --expanded
```

By default the output collapses binding and synthetic capability (CAP:) nodes into logical hops, with the role or permission combination each hop requires shown inline via `(via ...)`:

```text
 [1 hop ] serviceAccount:gcpwn-poc-target@my-project
        └─[CREATE_VERTEX_CUSTOM_JOB_AS_SA]─> serviceAccount:test-gcpwn@my-project  (via roles/aiplatform.user@project:my-project + roles/iam.serviceAccountUser@service-account:test-gcpwn@my-project)
        └─ holds roles/owner on organizations/123456789
```

Use `--expanded` to show every raw graph node and edge instead, including IAM binding nodes and synthetic capability (CAP:) nodes, so you can see exactly what each hop traverses:

```text
 [direct] serviceAccount:test-gcpwn@my-project
        └─[HAS_IAM_BINDING]─> roles/owner@org:123456789  (holds roles/owner on organizations/123456789)

 [1 hop ] serviceAccount:gcpwn-poc-target@my-project
        └─[HAS_COMBO_BINDING]─> combo_iambinding:CREATE_VERTEX_CUSTOM_JOB_AS_SA@...  (needs: roles/aiplatform.user@project:my-project + roles/iam.serviceAccountUser@service-account:test-gcpwn@my-project)
        └─[CREATE_VERTEX_CUSTOM_JOB_AS_SA]─> CREATE_VERTEX_CUSTOM_JOB_AS_SA@...
        └─[RunsAs]─> serviceAccount:test-gcpwn@my-project
        └─[HAS_IAM_BINDING]─> roles/owner@org:123456789  (holds roles/owner on organizations/123456789)

 [1 hop ] serviceAccount:dataflow-sa@my-project
        └─[HAS_IAM_BINDING]─> roles/dataflow.serviceAgent@project:my-project  (role roles/dataflow.serviceAgent on projects/my-project)
        └─[CAN_CREATE_SA_ACCESS_TOKEN]─> serviceAccount:test-gcpwn@my-project
        └─[HAS_IAM_BINDING]─> roles/owner@org:123456789  (holds roles/owner on organizations/123456789)
```

Other target selectors and filters:

```bash
# find paths to a specific service account
modules run process_og_attack_paths --graph-json output.json --to-sa target-sa@my-project.iam.gserviceaccount.com

# filter to paths starting from a specific principal
modules run process_og_attack_paths --graph-json output.json --to-role roles/owner --from serviceAccount:attacker@my-project.iam.gserviceaccount.com

# show every privilege reachable from a specific principal (all roles + SAs)
modules run process_og_attack_paths --graph-json output.json --from serviceAccount:attacker@my-project.iam.gserviceaccount.com --to-any --all-paths --summary

# scope to a specific project; skip principals that already hold the target directly
modules run process_og_attack_paths --graph-json output.json --to-role roles/owner --at-scope projects/my-project --no-direct

# skip Google-managed service agents as path sources (cuts expected-by-design noise)
modules run process_og_attack_paths --graph-json output.json --to-role roles/owner --exclude-service-agents

# machine-readable JSON output
modules run process_og_attack_paths --graph-json output.json --to-role roles/owner --json --output paths.json
```

### OpenGraph Node Customize TLDR

Run this after importing graph JSON into BloodHound to push custom node colors/icons. Run it with no arguments to get an interactive setup wizard.

```bash
modules run process_og_node_color_images \
  --push-custom-node-attributes-url http://127.0.0.1:8080/api/v2/custom-nodes \
  --custom-node-auth-mode signature \
  --push-custom-node-attributes-token-id <TOKEN_ID> \
  --push-custom-node-attributes-token-key <TOKEN_KEY>
```

### Adding Your Own Edges TLDR

To add a custom privilege-escalation edge, edit `og_defined_edges.json`. We cover a single-permission edge below; multi-permission rules are covered in the wiki.

1. Add the permission to the role dictionary. If `cloudkms.cryptoKeys.update` isn't already in `gcpwn/mappings/og_permission_to_roles_map.json`, add it to `scripts/build_predfined_perm_to_role_input.txt` and run `./scripts/build_predefined_perm_to_roles.sh scripts/build_predfined_perm_to_role_input.txt > perm_to_role_mappings.json`, then replace `og_permission_to_roles_map.json`. Or add the mapping manually using https://docs.cloud.google.com/iam/docs/roles-permissions.

2. Add a rule to `og_defined_edges.json`. `resource_scopes_possible` is where you might see a binding with that permission; `resource_types` are the actual target nodes. When the permission is bound at the project level, gcpwn fans out to matching resource nodes rather than stopping at the project.

```json
"single_permission_rules": {
  "CAN_DISABLE_KMS_KEY": {
    "permission": "cloudkms.cryptoKeys.update",
    "description": "Can update KMS crypto key settings including disabling or changing key behavior.",
    "resource_scopes_possible": ["project", "kmscryptokey"],
    "target_selector": {
      "mode": "resource_types",
      "resource_types": ["kmscryptokey"]
    }
  }
}
```

3. The resulting edge in BloodHound:

```text
user:alice@example.com
  -[HAS_IAM_BINDING]->
iambinding:roles/cloudkms.admin@project:my-project
  -[CAN_DISABLE_KMS_KEY]->
resource:projects/my-project/locations/us-central1/keyRings/prod/cryptoKeys/app-key
```

### OpenGraph Cypher TLDR

A few useful queries for exploring the graph in the BloodHound UI. Remove/alter the `LIMIT` clause as needed.

```cypher
-- See everything
MATCH (n)-[r]->(m) RETURN n, r, m LIMIT 1000

-- Hide service-agent noise
MATCH (n)-[r]->(m)
WHERE coalesce(n.is_service_agent, false) = false
  AND coalesce(m.is_service_agent, false) = false
RETURN n, r, m LIMIT 1000

-- Who holds roles/owner (or any role — swap the value)
MATCH p=(principal)-[:HAS_IAM_BINDING]->(binding:GCPIamSimpleBinding)
WHERE binding.role_name IN ["roles/owner"]
OPTIONAL MATCH (binding)-[r]->(target)
RETURN principal, binding, r, target, p LIMIT 1000

-- Service account → service account paths (up to 6 hops)
MATCH p=(sa1:GCPServiceAccount)-[*1..6]->(sa2)
WHERE (sa2:GCPServiceAccount OR sa2:GCPServiceAccountResource) AND sa1 <> sa2
RETURN p LIMIT 500
```

## Module/Data Output TLDR

### Module output format

Default output is `text`. You can switch workspace output format with:

```text
configs list
configs set std_output_format text
configs set std_output_format table
```

`table` mode requires the optional dependency `prettytable` covered in the installation section above.

### Data output and exports

```text
# Export all collected service data to one CSV blob
data export csv

# Export all collected service data to one JSON blob
data export json

# Export all collected service data to one Excel workbook
data export excel

# Export all collected service data to a specific Excel file path
data export excel --out-file ./gcpwn_export.xlsx

# Export hierarchy image (SVG)
data export treeimage

# Run direct SQL against SQLite (service tables by default)
data sql --db service "SELECT * FROM iam_allow_policies LIMIT 25"

# Wipe service tables for current workspace (destructive; leaves creds/workspace intact)
data wipe-service --yes
```

## Audit / Logging TLDR

GCPwn records what it does in a few places, so you can (a) reconstruct your own activity and (b) study the audit footprint your enumeration/downloads leave on the target. The main types:

**1. Run history (on disk, automatic).** Every module run is appended, timestamped, to a per-workspace log at `gcpwn_output/<workspace>/tool_logs/history_log.txt` — a `[START_MODULE]` / `[END_MODULE]` boundary per run (with the project id when it is per-project):

```text
[2026-07-10 14:31:02] [START_MODULE] Entering enum_iam module for prod-project-123...
[2026-07-10 14:31:07] [END_MODULE] Exiting enum_iam module for prod-project-123...
[2026-07-10 14:31:07] [START_MODULE] Entering enum_cloudstorage module for prod-project-123...
[2026-07-10 14:31:44] [END_MODULE] Exiting enum_cloudstorage module for prod-project-123...
```

**2. Console output lines.** Live output is prefix-tagged so it is easy to skim or grep: `[*]` info, `[!]` warning, `[X]` error, `[***]` progress. Add `-v` / `--debug` for verbose detail:

```text
[*] prod-project-123: 42 bucket(s), 3 externally/publicly exposed
[!] Download time budget (120s) reached for bucket acme-backups; skipping the rest and moving on.
[X] Module failed for project prod-project-123. Details below:
```

**3. Content-download audit records (`[DOWNLOAD]`).** Each file pulled to disk emits one greppable line — handy in a lab to correlate with the target's own Cloud/Drive audit logs. `--throttle <seconds>` paces the pulls so the pattern is deliberately observable for blue-team detection:

```text
[DOWNLOAD] downloader=alice@corp.com file='q3-financials.xlsx' id=1AbC...xyz exposure=anyone_with_link owner=bob@corp.com bytes=48213 -> gcpwn_output/PROD/downloads/drive/alice@corp.com/q3-financials.xlsx
```

```bash
# Pull Drive content slowly (2s between files) and pluck just the download records:
modules run enum_drive --all-users --download --throttle 2 | grep '^\[DOWNLOAD\]'
```

## Dependency Inventory

Direct runtime dependencies are sourced from `requirements.txt` (and loaded via `pyproject.toml`).

### Core utilities

- `boto3>=1.44.20,<2` (includes `botocore` transitively)
- `pandas==3.1.2`
- `requests==2.34.2`

### Google API and auth libraries

- `google-api-core==2.46.0`
- `google-api-python-client==2.204.0`
- `google-auth-httplib2==0.4.4`

### Google Cloud client libraries

- 60+ `google-cloud-*` service client libraries (roughly one per enumerated service) are pinned in `requirements.txt` — e.g. `google-cloud-compute`, `google-cloud-storage`, `google-cloud-resource-manager`, `google-cloud-bigquery`, `google-cloud-secret-manager`, `google-cloud-iam`, `google-cloud-container`, etc.

### Vertex/GenAI support

- `google-genai==3.8.0`

### Optional extras

- `prettytable==3.18.0` via `pip install "gcpwn[table]"`
- `xlsxwriter==3.2.9` via `pip install "gcpwn[excel]"`

### Dev-only extra

- `pytest>=9.0` via `pip install "gcpwn[dev]"`

### Release-build only dependency

- `pyinstaller==6.20.0` is used by `.github/workflows/build_release.yml` to package standalone executables for release artifacts.
- It is not required for normal runtime usage of GCPwn.

Tip: If you want an SBOM from GitHub, open this repository and go to `Insights` -> `Dependency graph`, then use `Export SBOM`.

## Repository Layout

- `gcpwn/`: main package root.
- `gcpwn/__main__.py`: `python -m gcpwn` entrypoint.
- `gcpwn/cli/`: command processor, workspace command handlers, and module dispatch.
- `gcpwn/core/`: session/config/db/runtime/export primitives, plus the shared helpers in `gcpwn/core/utils/` (enum framework, serialization, IAM, hierarchy, resume, etc.).
- `gcpwn/modules/`: the module tree, grouped by domain:
  - `gcpwn/modules/gcp/<service>/`: GCP service modules (e.g. `cloudstorage`, `cloudcompute`, `iam`, `bigquery`), each with `enumeration/`, optional `exploit/` / `unauthenticated/`, and `utilities/` (the real API logic).
  - `gcpwn/modules/workspace/`: Google Workspace / Cloud Identity modules (Drive, directory, groups settings, data transfer) plus shared `common.py` (domain-wide-delegation + service builders).
  - `gcpwn/modules/everything/`: cross-cutting orchestrators — `enum_all`, `enum_gcp`, `enum_google_workspace`, `enum_gcp_policy_bindings`, `exploit_gcp_setiampolicy`, `process_gcp_iam_bindings`.
  - `gcpwn/modules/opengraph/`: BloodHound OpenGraph build/export (processing stages + graph helpers).
- `gcpwn/mappings/`: static mapping/config data (`module_mappings.json`, `database_info.json`, `service_locations.txt`, `og_*.json` for IAM/escalation/service-agent data).
- `tests/`: unit and module-contract tests.
- `databases/`: a single SQLite database (`gcpwn.db`) holding workspaces, sessions, and service data (workspace deletes cascade to all of a workspace's rows).

## About

**Who is this for?** Pentesters automating GCP recon and exploit-path discovery; cloud security learners mapping APIs and permissions; security researchers doing batch enumeration and analysis.

**Author:** Scott (@WebbinRoot) via NetSPI · **License:** BSD-3-Clause · PRs and issues welcome.

**Talks and writeups:**
- fwd:cloudsec 2024: https://www.youtube.com/watch?v=opvv9h3Qe0s
- DEF CON 32 Cloud Village: https://www.youtube.com/watch?v=rxXyYo1n9cw
- Introduction blog: https://www.netspi.com/blog/technical-blog/cloud-pentesting/introduction-to-gcpwn-part-1/

**Credits:** Built on the shoulders of giants — [GMap API Scanner](https://github.com/ozguralp/gmapsapiscanner), [Rhino Security privilege escalation research](https://rhinosecuritylabs.com/gcp/privilege-escalation-google-cloud-platform-part-1/), [GCPBucketBrute](https://github.com/RhinoSecurityLabs/GCPBucketBrute), [Google Cloud Python docs](https://cloud.google.com/python/docs/reference).
