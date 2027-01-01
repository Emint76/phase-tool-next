"""One fixed File1 receiver, for a separately admitted harness only.

Caller owns the initialized binary stdio server and sole client endpoints.
No process creation, termination, retry, cleanup of unknown owners or inspect.
"""
from contextlib import nullcontext
import ctypes as C
import subprocess
import time

from phase_tool.canonical import canonical_bytes, canonical_digest, digest_bytes, parse_json_bytes
from phase_tool.mutation.ntfs import g01_creation_handle_test as g, g01_v2 as v
from phase_tool.mutation.ntfs.native import _require


def _events(kernel, nonce, fixture):
    api = kernel.k.CreateEventW
    api.argtypes = [C.c_void_p, C.c_int32, C.c_int32, C.c_wchar_p]
    api.restype = C.c_void_p
    events = {}
    for key in ('offer','ack','abort','armed','release'):
        name = 'Local\\Phase-G01-' + fixture + '-' + nonce + '-' + key
        events[key] = kernel.retain(kernel.call('CreateEventW', None, True, False, name))
        _require(kernel.events[-1]['winerror'] != 183, 'ntfs.g01_v2_event_collision')
    return events


def _self_identity(kernel):
    return kernel.identity(kernel.call('GetCurrentProcess', boolean=False))


def _exit_code(kernel, handle):
    api = kernel.k.GetExitCodeProcess
    api.argtypes = [C.c_void_p,C.POINTER(C.c_uint32)]
    api.restype = C.c_int32
    code = C.c_uint32()
    kernel.call('GetExitCodeProcess',handle,C.byref(code))
    return code.value


def _read(path):
    raw = g._fixed_read(path)
    value = parse_json_bytes(raw,maximum_bytes=65536)
    _require(type(value) is dict and canonical_bytes(value)==raw,'ntfs.g01_v2_record')
    return value


class Receiver:
    consumed = False
    case = v
    version = '2.0'

    def _records(self, base, binding):
        return nullcontext(base)

    def observe(self, server, base, binding_digest, installation_digest, request):
        _require(not self.consumed,'ntfs.g01_v2_consumed')
        self.consumed = True
        v = self.case
        k = self.kernel = g._G01Kernel()
        self.server = server
        binding = _read(base/'g01-creation-handle-test.json')
        identity = _self_identity(k)
        _require(canonical_digest(binding)==binding_digest and binding['campaign']==v.CAMPAIGN
                 and binding['fixture_uuid']==v.FIXTURE and binding['run_id']==v.RUN
                 and binding['cut']==v.CUT and binding['role']=='File1'
                 and binding['g01_creation_handle_test_version']==self.version
                 and binding['rpc_id']==v.RPC and binding['tool']==v.TOOL
                 and identity=={key:binding['harness'][key] for key in identity}
                 and binding['request_digest']==canonical_digest(request) and request['operation']=='execute',
                 'ntfs.g01_v2_receiver_binding')
        _require(type(server) is subprocess.Popen and server.args[1:]==[
            '-I','-S','-B','-u',str(base/'launcher.py'),'execute-mcp']
            and digest_bytes(g._fixed_read(base/'launcher.py'))==v.LAUNCHER
            and not server.stdin.closed and not server.stdout.closed,'ntfs.g01_v2_server')
        parent = int(server._handle)
        incarnation = k.identity(parent)
        deadline = binding['case_deadline_ns']
        window_ns = g._case_seconds(v.RPC) * 1_000_000_000
        def left():
            now = time.perf_counter_ns()
            _require(binding['case_started_ns']<=now<deadline<=binding['case_started_ns']+window_ns,
                     'ntfs.g01_v2_deadline')
            return (deadline-now)//1000000
        def wait(handle, ms):
            return k.call('WaitForSingleObject',handle,ms,boolean=False)
        def live():
            left()
            _require(k.identity(parent)==incarnation and incarnation['pid']==server.pid and wait(parent,0)==258
                     and k.identity(handle)==birth and wait(handle,0)==258,'ntfs.g01_v2_live')
        def read(name):
            with self._records(base, binding) as root:
                return _read(root / name)
        def save(name,value):
            with self._records(base, binding) as root:
                g._write_raw(root / name,value)
                _require(g._fixed_read(root / name)==canonical_bytes(value),'ntfs.g01_v2_readback')
        left()
        if self.version == '3.0':
            _require(type(deadline) is int and type(binding['case_started_ns']) is int
                     and deadline - binding['case_started_ns'] == window_ns,
                     'ntfs.g01_v3_clock')
            with self._records(base, binding) as root:
                _require(not any(root.iterdir()), 'ntfs.g01_v3_reuse')
        events = _events(k,binding['nonce'],v.FIXTURE)
        try:
            frame = v.frame(request)
            save('g01-v2-request.json',frame)
            wire = canonical_bytes(frame)+b'\n'
            left()
            _require(server.stdin.write(wire)==len(wire),'ntfs.g01_v2_send')
            server.stdin.flush()
            _require(wait(events['offer'],left())==0,'ntfs.g01_v2_offer_timeout')
            offer = read('g01-worker-offer.json')
            digest = canonical_digest(offer)
            ctx,inv,worker = offer['context'],offer['invocation'],offer['worker']
            with self._records(base, binding) as root:
                _require(g._fixed_read(root/'g01-v2-dispatch.json')==canonical_bytes(
                    v.dispatch(inv,binding_digest,installation_digest,server.pid)), 'ntfs.g01_v2_dispatch')
            reader = read('g01-before-original-query-close.json')
            _require(offer['g01_offer_version']=='2.0' and offer['binding_digest']==binding_digest
                     and all(offer[key]==binding[key] for key in ('nonce','campaign','role','fixture_uuid',
                             'run_id','rpc_id','tool','cut')) and offer['harness_identity']==identity
                     and offer['parent_pid']==server.pid and offer['go_sent'] is False
                     and offer['job_handle_duplicated'] is False and offer['original_deadline_ns']==deadline
                     and binding['case_started_ns']<=offer['captured_ns']<=time.perf_counter_ns()
                     and offer['cut_wait_deadline_ns']<=deadline and inv['run_id']==ctx['run_id']==v.RUN
                     and inv['request']==request and inv['operation_nonce']==ctx['operation_nonce']
                     and ctx['installation_digest']==installation_digest and offer['ready']['context']==ctx
                     and offer['ready']['pid']==worker['pid'] and offer['ready']['content_digest']==digest_bytes(b'X')
                     and offer['ready']['effect_digest']==canonical_digest(offer['effect'])
                     and offer['reader_digest']==canonical_digest(reader)
                     and all(reader[key]==binding[key] for key in ('campaign','role','fixture_uuid','run_id','nonce'))
                     and reader['creation_handle_closed'] is True and reader['all_streams_closed'] is True
                     and reader['installation_digest']==installation_digest
                     and reader['request']['operation_nonce']==ctx['operation_nonce']
                     and reader['request']['intent_digest']==ctx['intent_digest']==offer['intent_digest'],
                     'ntfs.g01_v2_offer')
            deadline = offer['cut_wait_deadline_ns']
            handle = worker['handle']
            birth = {key:worker[key] for key in ('pid','creation_filetime')}
            _require(type(handle) is int and handle>0 and handle!=parent and handle not in k.handles
                     and worker['pid'] not in (server.pid,identity['pid']),'ntfs.g01_v2_handle')
            live()
            k.retain(handle)
            ack = dict(g01_ack_version='1.0',offer_digest=digest,nonce=binding['nonce'],run_id=v.RUN,
                       harness_identity=identity,worker=worker,actual_receiver_live_handle_checked=True,
                       observation_authoritative=False,final_acceptance=None)
            save('g01-receiver-ack.json',ack)
            k.call('SetEvent',events['ack'])
            _require(wait(events['armed'],left())==0,'ntfs.g01_v2_arm_timeout')
            arm = read('g01-parent-armed.json')
            _require(arm==dict(g01_arm_version='1.0',offer_digest=digest,nonce=binding['nonce'],run_id=v.RUN,
                     receiver_ownership_acknowledged=True,cut_wait_deadline_ns=deadline,
                     original_deadline_ns=binding['case_deadline_ns'],armed_observed_ns=arm['armed_observed_ns'],
                     go_sent=False,final_acceptance=None) and offer['captured_ns']<=arm['armed_observed_ns']
                     <=time.perf_counter_ns(),'ntfs.g01_v2_arm')
            live()
            before = time.perf_counter_ns()
            server.stdin.close()
            server.stdout.close()
            _require(server.stdin.closed and server.stdout.closed,'ntfs.g01_v2_close')
            live()
            cut = v.disconnect(offer,arm,before,time.perf_counter_ns())
            save('g01-v2-disconnect.json',cut)
            left()
            k.call('SetEvent',events['release'])
            deadline = binding['case_deadline_ns']
            _require(wait(handle,left())==0 and k.identity(handle)==birth,'ntfs.g01_v2_exit_unknown')
            code = _exit_code(k,handle)
            left()
            observed_ns = time.perf_counter_ns()
            # Only WAIT_TIMEOUT on the same creation HANDLE establishes liveness.
            # A signaled process or a failed wait does not invalidate the Worker proof.
            server_wait_result = wait(parent,0)
            fact = dict(g01_exit_version='2.0',worker=worker,server=incarnation,run_id=v.RUN,
                        installation_digest=installation_digest,offer_digest=digest,
                        disconnect_digest=canonical_digest(cut),exit_code=code,wait_result=0,
                        observed_ns=observed_ns,worker_exit_established=True,
                        server_wait_result=server_wait_result,
                        classification='client-transport-only' if server_wait_result==258 else None,
                        events=list(k.events),final_acceptance=None)
            save('g01-v2-exit.json',fact)
        except BaseException:
            # Keep ownership, raw prefix and unknown status. Never signal GO or retry.
            k.call('SetEvent',events['abort'])
            raise
        k.close_local()
        return fact


class ReceiverV3(Receiver):
    from phase_tool.mutation.ntfs import g01_v3 as case
    version = '3.0'

    def _records(self, base, binding):
        return self.case.records(base, binding.get('work'))
