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

## Owner-approved A05-D deferral — 2026-12-26

For the next limited operational delivery of Phase 1.2 MIX for PCR Hepatitis,
the owner approves moving the full physical dynamic A05 (A05-D) campaign to
extended qualification. A05-D remains NOT_VERIFIED, not PASS or N/A; its
original requirements, negative results, counts and acceptance criteria remain
intact. This decision does not remove any path, identity, reparse-point,
admission or other protection, and does not change any product contract.

The intended use is one agent harness per Phase instance, with its own
isolated writable area and no concurrent independent writes to that area.
Before controlled operational acceptance:

- Establish and review actual deployment isolation, including the absence of
  other untrusted or independent writers that can alter the relevant namespace
  during Phase operations. An agent-count assumption or a directory name is
  not evidence of isolation.
- Retain static A05 (A05-S) acceptance and applicable component-level dynamic
  protection checks; assess their exact build, scope and affected regressions.
  The historical static PASS does not establish dynamic protection.
- Preserve mandatory path/identity protection, lifecycle, recovery, independent
  verification, installation and admission requirements for the intended
  operations. If the necessary operating constraints cannot be established,
  stop and retain the operational blocker.

Do not provision a separate computer or VM solely to complete A05-D during
this limited engineering stage. Preserve the historical test area and records;
this decision grants no permission to reuse, modify or delete them, to change
Windows policies, privileges or settings, or to run physical A05-D tests.

Full dynamic qualification must be completed on a separately authorized,
suitable environment before claiming full supported MIX qualification or
extending support to environments where the isolation assumptions do not
hold. See [A05 stand requirements](A05_STAND_REQUIREMENTS.md).
A limited delivery must explicitly state these restrictions and unverified
coverage in its acceptance and release documentation. This scope decision
is not itself operational acceptance, a qualified-profile activation, a
waiver of existing mandatory admission gates, or merge/release authorization.
If an unchanged mandatory gate requires A05-D evidence, it remains binding;
do not bypass it. Any prospective change of supported scope and admission
requires explicit review and approval through the normal procedure.

## Relationship to formal qualification

The historical [scenario resource index](../../qualification/scenario_resource_index_v1.json), [remaining formal qualification](FINAL_QUALIFICATION_REMAINING.md), original plan and prior verdicts remain unchanged. The full qualification campaign, its mandatory variants, repetitions, admission and release gates are not satisfied or waived. This clarification scopes the current engineering work, not the formal supported MIX release claim. In particular, deferring B01 does not turn it into PASS or N/A in the historical ledger. Other common-target concurrency-dependent cases require individual applicability review rather than blanket waiver. Canonical Evidence/Raw archival remains a separate authorized operation.
