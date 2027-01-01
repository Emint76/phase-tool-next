# Group11 — CI190 engineering results

Date: 2026-12-21. Status: accepted bounded engineering observations; **not full E01–E04 qualification, release approval, or canonical evidence publication**.

## Tested candidate

- Product: Phase 1.2.0rc1, MIX (native Windows Worker/NTFS, Linux Core/ext4 under Docker Desktop/WSL2).
- Tested source commit: `8670bb542c299a0a4b2e9c2edddec623954feb46`.
- CI190: [workflow run 50479740218](https://github.com/Emint76/phase-tool-next/actions/runs/50479740218).
- Wheel SHA-256: `dd34ada557b634f8ab39caf578872a4fe391e54fc3275a7b34a9d69fa791ae95`.
- Contract: `file_create.v2@1.0.0`.
- Physical run: `sol-11-20-ci190-file2-c190e011-7f42-4a63-8b15-0e1200000003`.
- Installation manifest SHA-256: `bf50f37f9219f6fb7f9e086f9aab5daa06bacb6ec947b9db1117a978b044f25a`.

This document records tests of the pinned candidate above, not of a later documentation commit.

## Accepted observations

| Experiment | Scope | Result |
| --- | --- | --- |
| SOL-11-21 | One physical File2 MIX execution, separate inspect, syscall evidence and process closure | PASS, 8/8 criteria |
| SOL-11-22A | Four controlled component fault injections on actual ext4, using the product's pinned-parent exclusive publication primitive | PASS, 4/4 |
| SOL-11-23 | Receipt-publication failure propagation through the actual lifecycle/application error handling, with synthetic preceding stages | PASS |

SOL-11-21: one exclusive create of a 65,536-byte NTFS file, with matching independent readback and successful file then parent-directory `NtFlushBuffersFileEx` on the correct object identities. One execute and a separate inspect returned exit 0 and `succeeded_verified`; inspect reported `target_verified=true`. Linux Core published `native-terminal-proof.json` (11,698 bytes) and `receipt.json` (6,212 bytes) using actual `O_TMPFILE`, write, file fsync, `linkat(AT_EMPTY_PATH)`, then parent-directory fsync. Both file and parent inodes matched the read-only inventory. The retained Worker creation-handle witness established exit 0; Core, Reader and tracing closure were recorded.

SOL-11-22A used one injection per case. The first three cases (partial write then EIO, file fsync EIO, publication EIO before link) left the canonical name absent. Directory fsync EIO after actual publication left a complete 35,000-byte artifact with matching readback. Each call raised the injected error, and the staging descriptor was closed. The observer was a separate process.

SOL-11-23 injected EIO once at the receipt publication boundary after real publication of a synthetic proof. The actual error path returned exit 40, `ntfs.native_lifecycle_unresolved`, `success=false`, `possible_dispatch=true`, `receipt_publication_attempted=true`, `receipt_digest=null`, `retry_authorized=false`. The primary cause survived; the separate readback found the proof and no receipt. There was no repeat publication. Admission, preceding outcome, channel/seal and proof-verification fixtures were synthetic.

## E01–E04 mapping

The mapping below follows [scenario_resource_index_v1.json](../../qualification/scenario_resource_index_v1.json) at the tested commit, rather than redefining qualification gates.

| Case | Confirmed engineering observation | Remaining limits |
| --- | --- | --- |
| E01 | Successful real file and correct parent-directory flush, Windows NTFS and Linux ext4, on one File2 MIX run. | Full applicable variants, lanes, repetition rules and native error paths are not closed by this run. |
| E02 | Observed Windows native flush requests and Linux VFS/ext4 fsync path, with successful returns. | Transport forwarding beyond observed boundaries, downstream host/storage flush and persistence are not established. No power-loss claim. |
| E03 | Component fault checks preserve absent-or-complete canonical names; receipt publication failure reaches the application without a false success response. | Not a physical end-to-end MIX fault campaign; other preparation/evidence paths, crash/restart and post-publication receipt failure handling are not fully covered. |
| E04 | Actual ext4 anonymous staging and linkat publication path observed and exercised with component fault injections. | Named fallback was not separately exercised in this campaign. No FULL/NTFS evidence/preparation scope claim. |

## Evidence package

Retained separately from Git:

- Filename: `group11-ci190-observations.zip`.
- Size: 82,406 bytes; 85 entries (83 source evidence files, REPORT.md, MANIFEST.json).
- Archive SHA-256: `94a8252e759f6ad639b460d87710ece5637ada21cbbfc4b335c0209505261348`.
- Independent package check: ZIP integrity and all 84 manifest-listed entries verified; the manifest does not list itself.
- SOL-11-21 RAW SHA-256: `938fdc7cef1ae26e69079826a93983472db30f253f89eea73035e79070b5f8b4`, 3,306 events.
- SOL-11-21 receipt profile digest: `sha256:6b0113d10bc1b495d16d7b609d54cb37e13fa82aa1587321c3f6b1bda86ea332`.
- Relevant archive members: `SOL-11-21/native-results.json`, `SOL-11-21/bpftrace.raw.log`, `SOL-11-21/reader-original/`, `SOL-11-22A/matrix.json`, `SOL-11-23/final.stdout`, `SOL-11-23/independent-readback.json`.

Canonical Evidence/Raw publication is pending separate archive authorization. The Git record and archive digest do not replace that authorization or the actual retained evidence package.

## Preparation lessons and disposition

Earlier SOL-11-13 and SOL-11-18 attempts failed before successful mutation: a missing Linux sysconfig dependency pin and an uninitialized evidence history directory, respectively. Diagnostic reproductions identified both preparation defects; the subsequent independent installation corrected them without changing product source. SOL-11-22 stopped before injection because of mount-target spelling; SOL-11-22A corrected the diagnostic mount only. A preliminary SOL-11-23 fixture error stopped before publication, then the fixture was corrected and the intended single injection executed.

The bounded Group11 engineering program is accepted. No automatic retry of previous unresolved runs and no additional Group11 trials are authorized by this record. Formal qualification remains open, including its applicable admission, scope, repetition and resource requirements. Next engineering work: Group4, then Group3. No product source change or release promotion is implied.
