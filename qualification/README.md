# Docker Desktop NTFS qualification campaign (in progress)

This directory starts an execution of the immutable six-document qualification
program dated 2026-10-21. It is **not an NTFS support declaration**. Production
admission, Core, contracts, registry and guarantee profiles remain unchanged.

Current execution outcome: **the tested MIX composition is blocked by a real
bundle RENAME_NOREPLACE failure**. See [RESULTS.md](RESULTS.md) for measured
results and independent verification, and [ROLLBACK.md](ROLLBACK.md) for the
preserved baseline. No support release is accepted. Follow-up decisions are
tracked in [#12](https://github.com/Emint76/phase-tool-next/issues/12); the
separate large binary version gap is [#13](https://github.com/Emint76/phase-tool-next/issues/13).

Current candidate base: main `721945ce46546e82ef31134d1e1bb54802a1d027`.
Historical runtime reference: v1.1.0 `5ba874f77e9225aae29e6c84cfc3f776df557c9c`.
The runtime files in these trees are identical. Separate reference provenance
and future candidate results must still be preserved.

## Scope and gates

MIX means direct NTFS result/current/object storage with isolated ext4 evidence
and preparation. FULL is a separate scope and cannot inherit MIX acceptance.
All A01–F09, G01–G06 and R01–R12 remain applicable as specified by the program.
Tests run with nonroot UID/GID 10001, network=none, cap-drop=ALL,
no-new-privileges, at most two owned containers (2 CPU, 2 GiB, 128 pids each).
No production mounts, Docker socket, global settings or host restarts are used.

The initial harness executes early E01 and sequential D02 primitive gates, ten
repeats each, first REF and then MIX. These gates do not replace the remaining
program, concurrency tests, syscall semantics review or full Phase lifecycle.
If an essential primitive fails, dependent mutation stops and remaining cases
stay NOT_VERIFIED. The original counterexample must be retained.

This small stage allocates under 256 MiB with a 4 GiB reserve checked on the host
and relevant ext4/NTFS roots. The current REF and MIX resource rules are listed below.
A short first-failure
run retains requested/completed counts and is never treated as ten passing
repeats. The image is an offline directory-only derivative of the available
v1.1.0 image, without package installs, pulls or image exports.

`transport_gates.py` has no deletion routine and no admission override. Its
fixed mount roots require campaign owner tokens. The syscall observer calls the
genuine `os.fsync`; D02 calls the installed, unchanged `_rename_noreplace`.
Primitive calls are synthetic L1 tests, never an alternative document route.
The `archive` action publishes temporary reports through unchanged Phase to
own ext4 records/evidence volumes. `inspect` must run in the independent
read-only verifier after publication. No raw stdout alone is durable evidence.

Before running this harness, an independent reviewer must assess all write
boundaries, expected outcomes and false-positive risks, including the setup
commands and ownership map. A fresh campaign UUID and ownership manifest are
mandatory. No container/volume is accepted by name alone; labels, IDs and mounts
must match. No cleanup is currently implemented: retain owned resources.

## Owner-approved prospective resource policy (2026-12-25)

This permanent PCR Hepatitis project policy applies to new engineering,
qualification and archival work. It replaces the fixed 32 GiB cumulative
campaign budget as a prospective project-management constraint. The owner
approved this decision on 2026-12-25. Previous campaign records, verdicts,
pinned plans and approved scopes remain immutable.

- For each actual affected physical storage pool, use a reasonable estimate of
  incremental peak demand, including simultaneous copies and temporary/control
  data. If measured free space minus the mandatory operating reserve is at least
  twice that estimate, resource capacity is sufficient. Do not reconstruct
  historical consumption merely to enforce an arbitrary cumulative quota.
- If an incremental demand cannot reasonably be quantified, do not invent a
  numerical budget or block work solely because an estimate is unavailable.
  Still establish actual destination and backing identity, measure available
  capacity and preserve mandatory reserves; apply necessary live safety checks
  and stop on unsafe conditions. An unknown estimate is not proof of capacity.
- Retain the existing mandatory 4 GiB operating reserve on each applicable pool
  and all other mandatory product, filesystem, platform, isolation, ownership,
  admission, contract and safety constraints. Count shared backing capacity
  together, rather than counting it twice. The policy does not alter payload,
  protocol, timeout, memory or product guarantees.
- Prefer a fresh bounded capacity observation and a simple peak estimate for
  bounded small operations. Use more detailed planning and monitoring only when
  necessary for the actual risk or required by an applicable approved gate.
- No historical ledger rewrite, guard suppression, artificial admission,
  automatic retry or grandfathered authority. Where an existing pinned
  controller, F4 wrapper, plan, approval or resource matrix enforces the old
  cap, issue an explicitly reviewed prospective successor through its normal
  authorization process before use. Do not run that route while the existing
  binding rejects it. This document changes project policy, not executable
  controls or the product's formal qualification status.

For the pending SOL-ARCHIVE engineering evidence package, preserve the
established Phase 1.1 Evidence/Raw canonical destination and external
retention of primary evidence. The previous F4 refusals remain valid
historical records.

### Owner-approved prospective archival route (2026-12-25)

The owner approves evaluation and preparation of the existing Phase 1.1
high-level File Create v2 route for ordinary engineering evidence archival,
rather than developing another campaign-specific F4 controller. The
[reference integration guide](https://github.com/Emint76/phase-tool-next/blob/5ba874f77e9225aae29e6c84cfc3f776df557c9c/docs/development/RC01-INTEGRATION.md)
documents publication version 2.0 and independent inspection. Prefer the
existing admitted MCP interface; use the documented CLI only where the
local integration policy permits it.

Before any canonical write, the competent local archive authority must
confirm that this ordinary publication route is permitted for the exact
canonical destination and input, including any required catalogue/index
and retention semantics. Establish the accepted installed Phase 1.1
artifact, actual endpoint, physical pool and disjoint roots, unused
locator(s), input byte identity and fresh resource preflight under the
approved double-headroom policy. Obtain all required exact preparation
and physical authorizations. After one authorized publication, require
the ordinary receipt, independent read-only inspection and readback
matching the original length and SHA-256. Retain all original evidence
and stop on an unresolved result without automatic retries.

The product's ability to publish opaque bytes does not establish
permission to use a protected archive destination or supersede an
archive-specific format or indexing requirement. If the responsible
authority requires F4, its existing enforced checks and scope remain
binding until an authorized successor is accepted. Do not select another
endpoint, root, key, locator or invocation mechanism to evade a refusal.
This documentation decision authorizes no physical operation, changes no
executable control, and grants no qualification or release credit.

The following sections record the historical campaign rules. Their fixed cap
is not the policy for new project work, but remains enforced wherever an
unchanged approved controller or binding requires it until an authorized
successor is ready.

## Resource admission for REF and MIX (2026-11-11)

The campaign owner approved a separately calculated free-space requirement for
each resource-intensive scenario. The original 32 GiB campaign cap, 4 GiB
operating reserves, test objects, counts, deadlines and acceptance criteria
continue to apply. The six original programme documents are preserved as inputs.

Use one reviewed resource controller for setup, publication, independent
verification and closure. The case manifest binds the installed artifacts,
source object identities, actual mounts, schedule, writer width and copy
lifetimes. Price source files, preparation, frozen evidence, private snapshots,
target/stage, version archives, restores, and every retained control occurrence.
Carry previous holdings and outstanding reservations forward across cases.

Measure C:, S:, guest ext4 and Docker VHDX against their actual backing identities.
If ext4 is backed by a VHDX on C:, direct C: writes and possible VHDX allocations
share the same host capacity. Guest ext4 free space is an additional constraint.
Compute each initial floor from the scoped remaining peak plus its operating
reserve. The separate VHDX high-water limits cover apparent and allocated growth.

Reserve the full in-flight amount before dispatch. Use fresh observations before
starting and the reviewed bounded sampling cadence while each owned action runs.
Stop further dispatch on stale or incomplete evidence, a lost storage identity,
an exceeded bound, or uncertain closure. Preserve the actual bytes and outstanding
allocation for unknown outcomes. Settle an unused reservation only after exact
ownership, closure, coverage and independent readback have been established.

The portable [scenario index](scenario_resource_index_v1.json) covers the 47
original cases and eight later resource groups. It records applicability and
inputs needed for review. Actual admission requires the complete retained ledger
and a fixed, independently reviewed matrix for the exact plan and deployment.

The [resource controller](unified_resources_v4.py) computes per-case floors
and checks supplied observations, reservations and closure. The
[reviewed plan binding](resource_review_binding_v3.py) verifies exact matrix
and source-graph pins supplied by the fixed test deployment. Together they
reuse the existing [B08 arithmetic](b08_resources.py). Run the numeric models
from the repository root.

```sh
python -B -m unittest discover -s qualification -p "test_*resources*.py"
```

The portable modules do not collect live measurements or start cases. The
physical sampler, backing-identity checks, raw evidence capture and closure
binding still come from the separately reviewed isolated qualification
deployment. Its real C:, S:, ext4 and Docker VHDX observations are required
before and during each case. The models do not admit any deployment or grant
qualification credit.

The prior B08 REF result remains valid within its recorded scope. Its historical
floors below apply to that exact route. Recalculate the Windows-input MIX route
by boundary variant from its complete driver and current ledger. At the current
source review, the 4 GiB aggregate Bundle variants in the Windows-input route
still exceed the campaign envelope together. Smaller D07 variants use their own
exact plans. A scenario with unpriced work or insufficient capacity remains
NOT_VERIFIED. See the reproducible resource checkpoints in
[Draft PR #14](https://github.com/Emint76/phase-tool-next/pull/14).

## B08 resource addendum (2026-11-06)

This historical addendum records the original B08 route. It uses
[b08_resources.py](b08_resources.py) for its admission and monitoring.

| B08 lane | C: free | Docker ext4 free | S: free |
| --- | ---: | ---: | ---: |
| Linux REF | 14 GiB | 13 GiB | 9 GiB |
| NTFS MIX | 14 GiB | 11 GiB | 11 GiB |

Inventory prior owned host files, volumes, writable layers and retained evidence.
Require retained plus the next peak to stay below 32 GiB. Count both boundary
fixtures, preparation, frozen data, open snapshots, outputs and control
artifacts. Additional archive or restore copies require their own peak review.
The table assumes originals on S: and Docker data VHDX on C:. Verify that
placement and check guest free space and host free space separately.

Run one large case at a time. During source generation, publication and
independent verification check the 4 GiB remaining reserve on each store,
the actual free-space draw and VHDX growth. Stop the owned run on a failed
observation or budget breach and retain the observed state before any retry.
Use a separate read-only verifier and keep native receipts and resource samples.
File v1 remains capped at 1 MiB and File v2 at 2 GiB. A passing MIX resource
check does not grant an NTFS profile or admission.

## Initial acceptance matrix

| Scope | Transport guarantees | Publication family | Release claim |
|---|---|---|---|
| REF | NOT_VERIFIED | NOT_VERIFIED | Existing release only |
| MIX | NOT_VERIFIED | NOT_VERIFIED | None |
| FULL | NOT_VERIFIED | NOT_VERIFIED | None |

## Immutable input program hashes (SHA-256)

| File | Digest |
|---|---|
| QUALIFICATION_PLAN.md | a502b958c18db8cdcf4e79c295da41393a796a47109e36621e987f2739a919f3 |
| GUARANTEE_MATRIX.md | 0fc883fb9d6ced9e7498f795e97743d8307b5c8b4155f30a719b7c5ea95aaa80 |
| TEST_ENVIRONMENT.md | c50b825d722eacaec2d3ba220bcf5e7d281fd83b75e6efbcb6127fe97f09eb9a |
| ACCEPTANCE_CRITERIA.md | 1da00be0854f0397467d568971c3d296d01a4294572dfd0034defcf75421f71c |
| IMPLEMENTATION_IMPLICATIONS.md | 84082732db5ac4dbc25d97ab6e928177d4761116a575cbe2addedc1993fb8c36 |
| EXECUTIVE_SUMMARY.md | c40a695f7c5021f63aa86e44c2e15fdf51f62b0df62430f26e4988c0967b1df1 |

## Rollback/readiness

Before any runtime change preserve v1.1.0 wheel, sdist and OCI bytes. Runtime
rollback must use exact accepted artifacts, preserve all new data/evidence, and
refuse unsupported roots. Code rollback uses a normal revert PR; tags/history
are immutable. Old→new→old execution, CLI/MCP, post-release download/install,
historical-evidence compatibility and independent implementation/evidence review
are mandatory before a support release. None have been completed yet.
