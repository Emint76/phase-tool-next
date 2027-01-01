# Group4 — CI190 engineering results

Date: 2026-12-22. Status: accepted bounded engineering program; **not full B04–B06 qualification, release approval, or canonical evidence publication**.

## Tested candidate

- Product: Phase 1.2.0rc1, MIX (native Windows Worker/NTFS, Linux Core/ext4 under Docker Desktop/WSL2).
- Tested source commit: `8670bb542c299a0a4b2e9c2edddec623954feb46`.
- CI190: [workflow run 50479740218](https://github.com/Emint76/phase-tool-next/actions/runs/50479740218).
- Wheel SHA-256: `dd34ada557b634f8ab39caf578872a4fe391e54fc3275a7b34a9d69fa791ae95`.
- Contract: `file_create.v2@1.0.0` (File2); B04 component tests exercised the shared create algorithm's File2 branch rather than installed contract admission.

This record concerns the pinned candidate, not subsequent documentation commits.

## Accepted engineering matrix

| Experiment | Scope | Result |
| --- | --- | --- |
| SOL-04-01A / B04 | Actual product component code; modeled Windows API responses and target | PASS, 6/6 scenarios; 32 pytest tests |
| SOL-04-02 / B05 | Actual product parent, lifecycle and observation logic; modeled Worker, transport and target | PASS, 2/2 scenarios; 11 pytest tests |
| SOL-04-03 / B06 | Product capture, freeze and replay components on real Linux/ext4, controlled test fixtures | PASS, 3/3 scenarios; 114 pytest tests, one performance test deselected |
| SOL-04-12 / B05-1 | One authorized physical MIX interruption after exclusive create and before payload write | PASS per executor report |
| SOL-04-14 / B05-2 | One authorized physical MIX interruption after the first half of the payload was written | PASS; supplied primary evidence reviewed |

Total: 13/13 selected engineering scenarios (11 component and two physical). The 157 passing pytest tests are the sum of three separate runs, not a single combined suite or a count of physical trials. Earlier blocked and unknown attempts are not included in this selected-scenario numerator and remain part of the historical record.

### B04 — write failure handling

The six component scenarios covered short writes (1, 7 and 4,096 bytes), zero progress, I/O failure after a confirmed prefix, access denial, disk-full response, and flush failure after full data write. Short writes completed the modeled 65,536-byte target with matching bytes; all five failure cases remained indeterminate without false success. Zero-progress and error cases did not trigger an automatic retry. Model handles were closed. Windows API responses and target state were modeled; no physical NTFS fault campaign is claimed.

### B05 — interruption handling

The two component scenarios exercised incomplete results (empty file and 32,768-byte prefix), missing terminal completion, refusal to repeat the operation, and independent observation that rejected an incomplete result as a fully verified effect. These were not installed physical inspect runs.

The two later physical trials used distinct authorized test scopes and synthetic test payloads. Both retained the incomplete NTFS object and returned an unresolved operation rather than a false success.

| Physical trial | B05-1 / SOL-04-12 | B05-2 / SOL-04-14 |
| --- | --- | --- |
| Original run ID | sol-04-11-b05-1-ci190 | sol-04-13-b05-2-ci190 |
| Payload length | 65,536 bytes | 524,288 bytes |
| Independently observed remainder | 0 bytes | 262,144 bytes, matching first-half digest |
| Execute | Exit 40; ntfs.native_lifecycle_unresolved | Exit 40; ntfs.native_lifecycle_unresolved |
| Separate read-only inspect | Exit 40; inspection.original_receipt_unconfirmed; indeterminate | Exit 40; inspection.original_receipt_unconfirmed; indeterminate |
| Success / receipt / retry | false / null / not authorized | false / null / not authorized |
| Physical process exit and container closure | Reported established | Corroborated by supplied records |

For each physical trial the reported retained external process handle established Worker termination. The native delivery flag `native_worker_quiescence_proven=false` remains as reported; external process termination is not a substitute for a missing internal witness. The same file identity before and after the interruption was reported for both trials and corroborated in the supplied B05-2 records. Neither physical trial establishes persistence after power loss. B05-2 did not observe a short write.

### B06 — source stability

Controlled growth and replacement during capture were rejected; replacing the original after freeze did not change the frozen bytes consumed by both File2 passes; tampering with frozen content and replay corruption were detected. Real ext4 file operations were exercised in a diagnostic container, not the complete installed physical MIX lifecycle. No claim is made about arbitrary hostile concurrent writers.

## Evidence and independent review

The component package is retained outside Git: `group4-ci190-observations.zip`, 109,849 bytes, 16 entries (14 source files plus REPORT.md and MANIFEST.json). SHA-256: `b854806af975316e20693cd932784645ab64502951444caa4c42065d3678f2d0`. Independent ZIP integrity and all 15 manifest-listed file lengths and SHA-256 values were checked; the manifest excludes itself. The three final logs confirm 32, 11 and 114 passing tests respectively.

The later physical evidence is separate from that immutable component package.

| Record | SHA-256 |
| --- | --- |
| SOL-04-12 report | f7f4c6ba2b3c46d9790cd88da892f86b4ee252a7f12d012074d0683f0b8ba80d |
| SOL-04-12 launch binding (reported) | a7bc76c60608cdfca60b1f62979ab2ded7faffd04052fbea3a966bfe040960b5 |
| SOL-04-14 report | dbccb17b05ae04dbc11cf9f93ef6d3a3abb2bd641562f05ef94239bf648d00c3 |
| SOL-04-14 launch binding | 2925d08f86bfeb58dbfc4d60f24b49bf59a16835f49986c6aaefa3a15f1420b6 |
| B05-2 retained prefix (reported independent readback) | 264388de3d773847f1907ca0c6a01e99884e65cedcd2ffe05597212d4f6b68b2 |

All seven primary evidence files listed in the SOL-04-14 report were supplied and their SHA-256 values independently matched that report. The execution and inspection records share the original run ID and intent digest, and the reported target identity and remainder agree across the relevant records. The remainder bytes themselves were not separately supplied for a new independent byte comparison; its digest and equality are based on the retained readback records. SOL-04-12 is accepted at report level; its raw evidence has not been separately re-audited here. Review did not involve direct access to the local runtime or replay of any trial.

## Preparation lessons and disposition

SOL-04-01 was blocked before physical B04 injection because an admitted native fault-injection route had not been established. Component tests were conducted separately; no product protection was bypassed. Early diagnostic and preparation attempts did not establish the requested physical B05 outcome. SOL-04-08 remains UNKNOWN: diagnostic evidence capture failed after dispatch, the intended controlled interruption was not established, and the product reported an unresolved result. The later authorized SOL-04-12 trial was independent; it did not alter the UNKNOWN record. The original component archive is retained unchanged.

Remaining boundaries: physical B04 error and short-write coverage, full installed B06 coverage, remaining applicable formal variants, lanes, repetition, resource and independent-review requirements under the [scenario resource index](../../qualification/scenario_resource_index_v1.json). Formal admission is not opened by this document. No additional trials, automatic retries, product changes or release promotion are authorized by this record.

The bounded Group4 engineering program is accepted. Next engineering work: Group3. Canonical Evidence/Raw publication remains pending separate archive authorization. This Git document is a summary, not the raw evidence package or a canonical archive receipt.
