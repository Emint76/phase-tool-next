# Group3 — CI190 engineering results

Date: 2026-12-23. Evidence collection accepted; selected engineering observations accepted as stated below. **Group3 is not fully passed; this is not formal qualification, release approval, or canonical evidence publication.**

## Candidate

- Phase 1.2.0rc1 MIX, source `8670bb542c299a0a4b2e9c2edddec623954feb46`.
- CI190: [workflow run 50479740218](https://github.com/Emint76/phase-tool-next/actions/runs/50479740218).
- Wheel SHA-256: `dd34ada557b634f8ab39caf578872a4fe391e54fc3275a7b34a9d69fa791ae95`.
- Contract: `file_create.v2@1.0.0`.
- Tests apply to this pinned candidate, not subsequent documentation commits.

## Matrix

| Case | Engineering result | Observation |
| --- | --- | --- |
| B03-01 | PASS | 0 bytes |
| B03-02 | PASS | 1 byte (NUL) |
| B03-03 | PASS | 262,143 bytes |
| B03-04 | PASS | 262,144 bytes |
| B03-05 | PASS | 262,145 bytes |
| B02-01 | PASS under separately documented corrected criterion | Existing identical data; pre-execution refusal, unchanged object |
| B02-02 | PASS | Existing different data; pre-execution refusal, unchanged object |
| B02-03 | UNKNOWN | Hard-link aliases unchanged, no terminal receipt/proof |
| B01 | BLOCKED, no execution | No confirmed standard path to two executable File2 admissions for one common physical target |

Eight physical trials: seven PASS, one UNKNOWN. One additional BLOCKED planning case. No retries. These are selected engineering scenarios, not the full formal case matrix.

## Evidence

B03: each execute returned exit 0, success=true, executed, succeeded_verified. Separate read-only inspect returned exit 0, success=true, target_verified=true, matching run, intent and receipt digests. Independent NTFS readback records contain the expected lengths and SHA-256 values for the five deterministic inputs (byte i = i % 251). B03 launch binding SHA-256: `c9b7369646e6a5877013f7bc6f26c1231037d95f1f1a065155bfc2ef05b6f176`.

B02-01/02: exit 10, target.destination_exists, rejected, not_executed, mutation_attempted=false. Existing file lengths, hashes, identities and link counts were preserved. The original B02-01 FAIL against the incorrectly narrow exit-20 criterion and the preliminary machine UNKNOWN remain in the record. The separate addendum accepts the contract's pre-mutation rejection outcome; no repeat was performed. B02 launch binding SHA-256: `7b409b6c104696f89c6e3f041b4e62f7bcaa18dd96b32dfae8c929fa649cd8b7`.

B02-03: exit 40, ntfs.native_lifecycle_unresolved, possible_dispatch=false, no receipt or terminal proof. Both names retained the same 4,096-byte object, digest, identity and two links. Executor's saved reconstruction matches the recorded diagnostic digest `sha256:04b783ca76a449bb2bfb16fd398a20fc19a999a23734b56337082f0e93777f25` and identifies ntfs.file2_observation_changed in pre-dispatch observation. The source path is consistent with the single-link check. No Worker launch is inferred from that reconstructed path, not independently witnessed. Unchanged bytes and a reconstruction are not a substitute for a finalized refusal; UNKNOWN remains. Correct refusal handling without weakening protection, then regress and retest on the new candidate.

B01: planning established standalone single-original admission and common-history/lock requirements. No resources created, no physical run, no claim of failed exclusive-create protection. The standard component race test is not a physical File2 MIX concurrency result. Per [current owner-approved engineering scope](PCR_HEPATITIS_PHASE12_CURRENT_SCOPE.md), shared-target concurrent operation is deferred. Historical BLOCKED remains, formal coverage remains open; do not extend architecture solely to pass this scenario.

## Retained package and review boundary

- `group3-ci190-observations.zip`, 230,675 bytes, 289 entries.
- SHA-256: `3a595b6413e7c843d59d9c93df15979292eae71dac8a286675a2bb12b607d6b1`.
- Independent review of supplied ZIP confirmed archive integrity, complete manifest membership and lengths/SHA-256 of all 288 listed entries (manifest excludes itself). Reviewed primary CLI and NTFS readback records for all eight physical trials; B03 run/intent/receipt correspondence and B02 result classifications corroborate the report.
- Executor reports 285 historical files matched their local sources and retained stop records show 16/16 containers closed. Review has no direct access to original local runtime or retained target bytes and did not rerun diagnostics.
- The package contains original records, addendum, diagnostic reconstruction, and B01 plan; it is retained separately from Git. Canonical Evidence/Raw publication remains pending separate authorization.

## Disposition

Continue with correction of B02-03 and review of remaining applicable safety and deployment requirements for the isolated-agent use case. B01 full installed common-target concurrency is deferred, not passed or formally waived. Group3 does not establish all physical fault, variant, concurrency, or formal qualification coverage. No source change, admission change, automatic retry, or release promotion is authorized by this record.
