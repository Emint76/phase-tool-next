# File2 hard-link refusal — physical regression results

Date: 2026-12-24. Accepted bounded engineering correction and physical regression; not full qualification or release authorization.

## Candidate and disposition

- Fixed source: `158a737c452fd82d28ef18432f4278494455d7d6`, Phase 1.2.0rc1 MIX.
- [CI run 51572545408](https://github.com/Emint76/phase-tool-next/actions/runs/51572545408): three successful jobs. Executor reports 3,102 passed / 7 skipped per Python 3.11 and 3.12 matrix, including 21 target regressions, and 141 passed / 1 skipped locally.
- Wheel (CI artifact 17763642530, Python 3.11): 1,337,575 bytes; SHA-256 `6b5361ad587f9bfa3d3665aebf30d25cf1d105331b7c570fac8fff9733cd3eee`.
- Launch binding SHA-256: `5bf0fef3e07b434c4c731ae07eea85c4671fbbbbf15c8bb7423243125aabaede`.
- Contract: file_create.v2@1.0.0.

The fix confines multi-link presence evidence to preliminary destination rejection. It does not accept such a file as a verified result or relax ordinary write/inspection checks. The original CI190 UNKNOWN in [Group3](GROUP3_CI190_ENGINEERING_RESULTS.md) remains historical. Under the [current isolated-agent scope](PCR_HEPATITIS_PHASE12_CURRENT_SCOPE.md), the targeted B02 correction is now accepted; B01 remains deferred, not passed.

## Physical regression (SOL-FIX-04A)

| Scenario | Result | Preserved or verified state |
| --- | --- | --- |
| B02-03 | PASS, exit 10, rejected, target.destination_exists | Both names, shared File ID, two links, 4096 bytes and SHA-256 unchanged. |
| B02-02 | PASS, exit 10, rejected, target.destination_exists | Existing single-link object and all baseline properties unchanged. |
| B03-05 | PASS, exit 0, succeeded_verified | 262145 bytes, independent readback SHA-256 matches deterministic input; separate RO inspect exit 0, target_verified=true. |

Both rejected cases have mutation_attempted=false, possible_dispatch=false and a finalized no-dispatch acknowledgement with worker_count=0. Receipts and terminal proofs are retained. The successful case's execute and inspect agree on run, intent and receipt; the independent readback digest is `6a102a35ef13d267bf487c1520d82b4ff541787bc8c288ccf98aeebe7686016a`. Three executes and one inspect, no retries. Recorded six containers exited with PID 0 and exit 0; pair intervals do not overlap.

SOL-FIX-04 was BLOCKED before container start because of an erroneous commit literal in the launch script; its original outcome SHA-256 `27d994b692cf4aa5837350ab4fa2d7aaea6102816f73ac2042d0d7779843f2f7` is preserved. SOL-FIX-04A corrected the script, not the product or binding. No physical attempt was consumed in the blocked preflight.

## Retained evidence and review boundary

`SOL-FIX-04A-primary-evidence.zip`: 67,037 bytes, 81 entries, SHA-256 `38d44f8000d0ffc10460bbec44d0385f85424ae88fd7561c9a362f46e9455011`. Independent archive integrity and SHA-256 checks matched all 80 manifest-listed entries. The embedded launch binding and blocked outcome hashes match the stated values. Review of stored CLI results, no-dispatch proofs, receipt attachments (10/10 raw attachment digests), baseline/readback and container closure records corroborates the three results. Expected B03 input hash was independently recomputed; the live filesystem and original payload bytes were not independently accessed.

The four supplied ZIP packages (Group11, Group4 component, Group3, SOL-FIX) were independently checked for archive integrity and all 467 manifest-listed entries. Group4's later physical B05 evidence is separate from its component ZIP; its inclusion in canonical archival must be checked separately. No prior local source comparisons or complete live proof re-execution are implied by this review. Canonical Evidence/Raw publication remains pending the exact archive approval and standard procedure.

## Remaining scope

No additional B02 trial is required for this bounded correction. Earlier CI190 evidence remains tied to CI190, not automatically to this candidate. Assess affected remaining safety, lifecycle, runtime and deployment requirements before controlled operational use. The original formal plan, historical results and release gates are unchanged. No merge, release, or new physical authorization is granted here.
