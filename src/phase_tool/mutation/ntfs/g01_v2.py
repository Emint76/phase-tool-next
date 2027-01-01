"""One fixed owner2 File1 case; neither admission nor a qualification verdict."""
import uuid
from ...canonical import digest_bytes

LAUNCHER = 'sha256:79281d60cbc60af59fba38e8451c3d10d3aee357aa55c71e60d4fade63631c9f'
CAMPAIGN = '6d3d9f11-a04f-49ba-b5cf-913d857a29f9'
FIXTURE = str(uuid.uuid5(uuid.UUID(CAMPAIGN), 'File1:0'))
RUN = f'od2-{FIXTURE}-g01v2-file1-00'
CUT = 'file1-ready-validated-before-go'
RPC = 'g01v2-file1-00'
TOOL = 'phase_execute_prepared'


def request(root):
    return {'operation': 'execute', 'candidate_path': root + '/candidate.json',
            'input_paths': {'payload': root + '/payload.bin'},
            'expected_inputs': {'payload': [digest_bytes(b'X'), 1]},
            'maximum_candidate_bytes': 1048576}


def frame(request, *, run=RUN, rpc=RPC):
    args = dict(request, run_id=run)
    del args['operation']
    return dict(jsonrpc='2.0', id=rpc, method='tools/call', params=dict(name=TOOL, arguments=args))


def dispatch(invocation, binding_digest, installation_digest, parent_pid, *, rpc=RPC):
    return dict(g01_dispatch_version='2.0', invocation=invocation, binding_digest=binding_digest,
                installation_digest=installation_digest, parent_pid=parent_pid, rpc_id=rpc, tool=TOOL)


def disconnect(offer, arm, before, after, *, run=RUN, rpc=RPC):
    from ...canonical import canonical_digest
    from .native import _require
    _require(type(before) is int and type(after) is int and
             arm['armed_observed_ns'] <= before <= after < offer['cut_wait_deadline_ns'],
             'ntfs.g01_v2_disconnect_clock')
    return dict(g01_disconnect_version='2.0', offer_digest=canonical_digest(offer),
                arm_digest=canonical_digest(arm), rpc_id=rpc, run_id=run, worker=offer['worker'],
                stdin_closed=True, stdout_closed=True, before_ns=before, after_ns=after,
                live_before_and_after=True, final_acceptance=None)
