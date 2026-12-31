# G01 v2 — fixed File1 interruption (component candidate only)

No installation, approval, catalog entry or qualification is supplied here.
The baseline wheel `9e1a04b1ceb56311f57dd26ba98bee67ff4fb3d858ace1c60c7299efaeb593cc`
does **not** contain v2. Require independent source review, a newly built and
verified wheel and separate approval of the entire fresh deployment before use.

## Single prospective binding

- Campaign `6d3d9f11-a04f-49ba-b5cf-913d857a29f9`; owner2 fixture
  `d6d5e8f5-267f-5edd-b9f1-dca68f50c0df`; role File1, repeat 0;
  run `od2-d6d5e8f5-267f-5edd-b9f1-dca68f50c0df-g01v2-file1-00`.
- Both launchers use the exact bytes from `tests/fixtures/native/g01_v2_launcher.py:render`,
  SHA-256 `79281d60cbc60af59fba38e8451c3d10d3aee357aa55c71e60d4fade63631c9f`.
  The generator consumes only the pinned historical launcher. Startup 2.0,
  unqualified owner2 File1 admission, native manifest/graph and SDK pins remain mandatory.
- The sole non-SDK Windows dependency is `g01-creation-handle-test.json` beside
  the launcher. Pin the canonical bytes in both dependency maps. Same exact v1
  binding keys (including live harness PID, creation FILETIME, image path/hash,
  fresh nonce, root grants, evidence and preparation identities, contract,
  installation and 30 s case clock), with version `2.0`, the above constants,
  cut `file1-ready-validated-before-go`, plus `rpc_id=g01v2-file1-00`,
  `tool=phase_execute_prepared` and `request_digest` of `g01_v2.request(preparation_root)`.
  Pin the receiver, harness, exact client request, canonical candidate and all
  runtime bytes independently. The approved preparation root contains `payload.bin`
  (one byte X) and `candidate.json` (File1, `input_binding=payload`, fresh approved
  idempotency key, `target_locator=g01-v2.txt`). Require an absent target and unused run.
- Protect runtime and dependencies on both sides, their namespaces, startup,
  receiver and evidence for the entire possible Worker lifetime, including loss
  of server/harness. Separate writable exclusive telemetry leaves from immutable
  dependencies and Original. Prove custody, capacity, finite failure handling and
  sole client pipe ownership before launch. A digest check is not lifetime protection.

## Observation boundary

The approved harness must own a freshly initialized, idle binary stdio Popen
of the exact `execute-mcp` launcher, without other readers, endpoint duplicates,
background requests or retries. `tests/native_g01_v2_receiver.py:Receiver.observe`
takes that server, its launcher directory, the **independently approved** binding
and installation digests, and the exact prepared request. It does not start a
process or issue approval. The SDK server exposes just the fixed execute tool.

Keep the entire exclusive raw prefix: `g01-v2-request.json`, `g01-v2-dispatch.json`,
`g01-before-original-query-close.json`, `g01-worker-offer.json`, `g01-receiver-ack.json`,
`g01-parent-armed.json`, `g01-v2-disconnect.json`, `g01-v2-exit.json`.
The request and server claim precede Core. The offer joins the invocation, intent,
reader evidence, validated READY, effect and the actual duplicated Worker creation
HANDLE. The receiver checks the same live server and Worker around client stdin
and stdout closure. Only a matching release within the existing bounded wait
permits the parent to proceed to its ordinary GO. V1 still stops before sending
Original. Neither release nor exit proves GO delivery, server death, a commit or
receipt durability. The receiver waits on the duplicate (never a PID lookup),
records exit code even if nonzero, and gives no qualification credit.

On missing, inconsistent or late evidence: retain owners, raw files and resources;
no retry, inferred exit or automatic cleanup. After independent confirmation of
all writer quiescence, preserve and hash the Original and target, use a fresh
`inspect-mcp` / `phase_inspect` for that same run and installation, then compare
both snapshots and the original intent/receipt independently. Record uncertainty
as such. Do not recover, replace Original or infer success from target bytes.
This case covers client transport loss only, not server death or other windows.
