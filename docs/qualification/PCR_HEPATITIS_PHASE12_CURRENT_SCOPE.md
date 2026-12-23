# PCR Hepatitis — current Phase 1.2 MIX engineering scope

Date: 2026-12-23. Owner-approved operational scope clarification. This is a prospective project-scope decision, not a qualification waiver, production approval, or change to a product contract.

## Current concept

Each agent has its own Phase instance and its own isolated writable area and work products. Shared writable targets and multi-agent coordination over a common physical target are deferred to a future architecture stage. The current bounded use case must not depend on concurrent independent writes to the same target, including concurrent submissions from a single agent. The isolation and submission assumptions are operating constraints that must be established for the actual deployment; this document alone does not enforce them.

Preserve exclusive creation, no-overwrite semantics, root/identity checks, common locking where applicable, original-intent/history validation, admission, independent verification, error reporting, and all existing security controls. Do not remove protections or manufacture additional admissions to pass a test.

## CI190 disposition and remaining work

Tested candidate: Phase 1.2.0rc1 MIX, source `8670bb542c299a0a4b2e9c2edddec623954feb46`, wheel SHA-256 `dd34ada557b634f8ab39caf578872a4fe391e54fc3275a7b34a9d69fa791ae95`. See [Group11](GROUP11_CI190_ENGINEERING_RESULTS.md), [Group4](GROUP4_CI190_ENGINEERING_RESULTS.md), and the Group3 engineering record.

| Item | Disposition |
| --- | --- |
| B03 | Five physical File2 boundary cases accepted within their tested scope. |
| B02-01/02 | Two ordinary existing-target refusal scenarios accepted. |
| B02-03 | UNKNOWN retained: both hard-link names and bytes remained unchanged; a pre-dispatch observation error was reconstructed, but no ordinary terminal receipt/proof established the refusal. Correct error classification and terminal handling without weakening link/identity checks; regress and retest the affected case on a newly pinned candidate. |
| B01 | Historical BLOCKED retained. Full concurrent installed File2 creation on a common target is deferred for the current isolated-agent use case. No requirement to build a multi-execution admission mechanism solely to obtain this test result. Existing exclusive-create protections remain mandatory. Revisit when common-target concurrency becomes an intended supported use case. |
| Group4/Group11 | Accepted bounded observations remain valid only for the recorded candidate and test scope; physical, variant and formal coverage gaps remain recorded. |

Before recommending controlled operational use, establish actual isolation and applicable safety, deployment, independent inspection and recovery requirements for the intended routes. Assess remaining applicable tests against the documented use case, including path/identity protection, runtime lifetime, abnormal termination and unknown-result handling. Retain all unresolved evidence; do not treat untested behavior as absent, verified, or unsupported solely on the basis of this scope document. A newly built candidate requires affected regressions and appropriate acceptance; no automatic transfer of CI190 results.

## Relationship to formal qualification

The historical [scenario resource index](../../qualification/scenario_resource_index_v1.json), [remaining formal qualification](FINAL_QUALIFICATION_REMAINING.md), original plan and prior verdicts remain unchanged. The full qualification campaign, its mandatory variants, repetitions, admission and release gates are not satisfied or waived. This clarification scopes the current engineering work, not the formal supported MIX release claim. In particular, deferring B01 does not turn it into PASS or N/A in the historical ledger. Other common-target concurrency-dependent cases require individual applicability review rather than blanket waiver. Canonical Evidence/Raw archival remains a separate authorized operation.
