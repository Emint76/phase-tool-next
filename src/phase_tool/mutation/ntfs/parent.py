"""DRAFT fixed Windows owner for ONE existing Core native control channel.
Not imported/executed/admitted. Requires the accepted immutable launch boundary;
metadata/READY/ACK matches never authenticate that boundary. No journal/queue,
receipt writer, effect retry, process search, respawn, terminate or history owner.
"""
from __future__ import annotations
from .input_stage import (_active_input_deadline_ns, _cap_input_deadline, _input_observation_timeout_ms,
    _qualification_bulk_deadline_ns)

import os
import base64
import re
import threading
import time

from ...canonical import canonical_bytes, digest_bytes, parse_json_bytes
from ...errors import PhaseError
from ...paths import safe_relative_locator
from .native import NativeIdentity, _require
from .worker import validate_worker_ready, validate_worker_completion, _grant
from .process_witness import WindowsProcessWitness
from .windows_pipe import WindowsPipeFrames, _InputExecutePipeBoundary
from .file_create import observe_file
from .parent_result import _observation, _require_command_run_binding

_COMMON = {'protocol','version','channel_id','sequence','kind','run_id','intent_digest'}
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
_RUN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')


def _deadline():
    return _cap_input_deadline(time.perf_counter_ns()+30_000_000_000)


class _FailFirstPreparedAck:
    """One code-owned test fault, selected only by a pinned test launcher.

    This is neither a request option nor a Core fault/qualification grant. The
    accepted installation still owns code identity, admission and all effects.
    The legacy test withholds the validated ACK. The separate Owner3 fixture
    can send one fully framed ACK with a deliberately wrong PREPARED digest.
    """
    __slots__=('_launch','_consumed','_refuse_ack')

    def __init__(self,launch,*,_refuse_ack=False):
        _require(type(_refuse_ack) is bool,'ntfs.prepared_ack_test_role_required')
        self._launch=launch
        self._consumed=False
        self._refuse_ack=_refuse_ack
        self.check_launch(launch)

    def check_launch(self,launch):
        from .bootstrap import _is_bundle_recovery_launch
        _require(type(self) is _FailFirstPreparedAck and _is_bundle_recovery_launch(launch)
            and launch is self._launch,'ntfs.prepared_ack_test_role_required')
        request=launch.invocation['request']
        _require(launch._inspection_only is False and launch._bundle is True
            and type(request) is dict and request.get('operation')=='execute',
            'ntfs.prepared_ack_test_role_required')
        if self._refuse_ack:
            from .owner_semantic_contracts import semantic_owner_contract
            _require(launch._config.get('native_launch_version')=='3.0'
                and launch.manifest['contract']==semantic_owner_contract('Bundle2'),
                'ntfs.prepared_ack_test_role_required')
        launch.check_runtime()

    def fail(self,launch,message,ack_raw):
        self.check_launch(launch)
        _require(not self._refuse_ack,'ntfs.prepared_ack_test_role_required')
        _require(not self._consumed,'ntfs.prepared_ack_test_consumed')
        self._consumed=True  # Sticky BEFORE constructing/raising the deliberate error.
        raise PhaseError('ntfs.test_prepared_ack_delivery_failed',details={
            'test_fault_version':'1.0','fault':'fail_first_prepared_ack',
            'context':parse_json_bytes(canonical_bytes(message['context'])),
            'channel_id':message['channel_id'],
            'prepared_message_digest':digest_bytes(canonical_bytes(message)),
            'ack_digest':digest_bytes(ack_raw),'bytes_sent':0,
            'ack_send_attempted':False,'fault_consumed':True})


    def refusal_frame(self,launch,message,ack_raw):
        """Consume this test token and return inert data to the actual pipe owner."""
        self.check_launch(launch)
        _require(self._refuse_ack,'ntfs.prepared_ack_test_role_required')
        _require(not self._consumed,'ntfs.prepared_ack_test_consumed')
        self._consumed=True
        from .bundle_prepared import validate_prepared_ack
        ack=validate_prepared_ack(ack_raw,message=message)
        original=ack['prepared_message_digest']
        ack['prepared_message_digest']=original[:-1]+('1' if original[-1]=='0' else '0')
        refused=canonical_bytes(ack)
        details={'test_fault_version':'1.0','fault':'refuse_first_prepared_ack',
            'context':parse_json_bytes(canonical_bytes(message['context'])),
            'channel_id':message['channel_id'],'prepared_message_digest':original,
            'ack_digest':digest_bytes(ack_raw),'refusal_frame_digest':digest_bytes(refused),
            'valid_ack_send_attempted':False,'fault_consumed':True}
        return refused,details


class _NativeWindowsParent:
    """Transient owner of one Core ingress and at most one physical worker.

    Only the fixed accepted bootstrap constructs launch. Requests cannot supply
    a command, callback, implementation, profile, grant or effect. The Linux RO
    endpoint obtains the original tuple from existing Core evidence and parser.
    Separate native RO calls are performed by this owner, never by the worker.
    """
    def __init__(self, launch, core_pipe, *, _prepared_ack_test=None, _dynamic_a05_test=None, _g01_creation_handle_test=None):
        from .bootstrap import _NativeAcceptedLaunch
        _require(not getattr(self,'_initialization_attempted',False),
            'ntfs.parent_initialization_consumed')
        self._initialization_attempted=True
        _require(os.name=='nt' and type(launch) is _NativeAcceptedLaunch
            and type(core_pipe) is WindowsPipeFrames,'ntfs.fixed_native_parent_required')
        if _prepared_ack_test is not None:
            _require(type(_prepared_ack_test) is _FailFirstPreparedAck,
                'ntfs.prepared_ack_test_role_required')
            _prepared_ack_test.check_launch(launch)
        self._prepared_ack_test=_prepared_ack_test
        if _dynamic_a05_test is not None:
            from .dynamic_a05_test import _DynamicA05Test
            _require(_prepared_ack_test is None,'ntfs.dynamic_a05_test_role_required')
            if type(_dynamic_a05_test) is not _DynamicA05Test:
                from .staged_dynamic_a05 import _StagedDynamicA05Test
                _require(type(_dynamic_a05_test) is _StagedDynamicA05Test,'ntfs.dynamic_a05_test_role_required')
            _dynamic_a05_test.check_launch(launch)
        self._dynamic_a05_test=_dynamic_a05_test
        if _g01_creation_handle_test is not None:
            from .g01_creation_handle_test import _G01CreationHandleTest
            _require(type(_g01_creation_handle_test) is _G01CreationHandleTest
                and _prepared_ack_test is None and _dynamic_a05_test is None,
                'ntfs.g01_test_role_required')
            _g01_creation_handle_test.check_launch(launch)
            _require(launch._g01_original_reader is None,'ntfs.g01_test_original_reader_consumed')
            launch._g01_original_reader=_g01_creation_handle_test
        self._g01_creation_handle_test=_g01_creation_handle_test
        self._owner=os.getpid(),threading.get_ident()
        self._launch,self._pipe=launch,core_pipe
        self._sequence=0
        self._failed=False
        self._version1=launch._version1
        self._version2=launch._version2
        self._file2=launch._file2
        self._bundle=getattr(launch,'_bundle',False)
        self._file2_exchange_deadline=None
        self._qualification_exchange_deadline_ns = None
        generation=launch.manifest['native_read_installation_version']
        self._channel_version=(('1.3' if self._file2 else '1.2') if generation=='1.4' else
            {'1.1':'1.1','1.2':'1.2','1.3':'1.3','1.5':'1.4','1.6':'1.5','1.7':'1.6','1.8':'1.6','1.9':'1.7'}[generation])
        self._inspection_only=launch._inspection_only
        _require(type(self._inspection_only) is bool,'ntfs.fixed_role_required')
        self._consumed=self._inspection_only  # Read role has no unused GO slot.
        self._spawn_attempted=False
        self._go_attempted=False
        self._worker=None
        self._worker_count=0
        self._worker_finalized=False
        self._finished=False
        self._no_dispatch_finished=False
        self._partial_bytes=None
        self._ready_wire=None
        self._completion_wire=None

    def _after_worker_job_bound(self, process, parsed, deadline):
        token=getattr(self,'_g01_creation_handle_test',None)
        if token is not None:
            token.worker_job_bound(self._launch,process,parsed,_exchange_deadline_ns=deadline)

    def _usable(self):
        _require(self._owner==(os.getpid(),threading.get_ident())
            and not self._failed and not self._finished,'ntfs.parent_unavailable')
        self._launch.check_runtime()

    def _request(self,raw):
        self._usable()
        _require(not self._no_dispatch_finished,'ntfs.parent_finish_consumed')
        value=parse_json_bytes(raw,maximum_bytes=2*1024**2)
        _require(type(value) is dict and canonical_bytes(value)==raw,
            'ntfs.parent_request_shape')
        kind=value.get('kind')
        # Irreversibly consume before parsing/binding/spawn/read failure. A
        # buffered/repeated GO or finish cannot restore an unused worker slot.
        if kind in {'execute_file_create','execute_version1','execute_version2','execute_file2','execute_bundle','recover_bundle','finish_without_execution'}:
            _require(not self._inspection_only,'ntfs.inspection_only_operation_forbidden')
            _require(not self._consumed,'ntfs.parent_execution_consumed')
            self._consumed=True
        _require(_COMMON<=set(value) and value['protocol']=='phase.native.pipe'
            and value['version']==self._channel_version and value['channel_id']==self._launch.channel_id
            and type(value['sequence']) is int and value['sequence']==self._sequence+1
            and type(value['run_id']) is str and _RUN.fullmatch(value['run_id']) is not None,
            'ntfs.parent_request_binding_mismatch')
        self._sequence=value['sequence']
        if kind=='observe_file':
            _require(set(value)==_COMMON|{'root_binding','locator','expected_identity'}
                and value['intent_digest'] is None,'ntfs.parent_request_shape')
            if self._version2:
                from .version2_observation import _version2_grants
                installed=_version2_grants(self._launch.root_grants)
                _require(value['root_binding'] in installed,'ntfs.effect_grant_mismatch')
                grant=installed[value['root_binding']].as_dict()
            else:grant=self._launch.root_grant
            _require(value['root_binding']==grant['root_binding'],'ntfs.effect_grant_mismatch')
            locator=safe_relative_locator(value['locator'])
            expected=(None if value['expected_identity'] is None
                else NativeIdentity.parse(value['expected_identity']))
            if self._bundle:
                from .bundle_observation import observe_bundle
                from .bundle_execution import validate_bundle_observation
                answer=validate_bundle_observation(observe_bundle(_grant(grant),locator,expected_identity=
                    None if expected is None else expected.as_dict()),grant,locator)
            elif self._version2:
                from .version2_observation import observe_version2_file,validate_version2_observation
                answer=validate_version2_observation(observe_version2_file(_grant(grant),locator,expected=expected),grant,locator)
            elif self._file2:
                from .file2_execution import observe_file2_file
                precheck=(not self._inspection_only and not self._consumed
                    and value['run_id']==self._launch.run_id and expected is None)
                answer=observe_file2_file(_grant(grant),locator,expected=expected,
                    _destination_precheck=precheck)
            elif self._version1:
                from .version1_observation import observe_version1_file,validate_version1_observation
                answer=validate_version1_observation(observe_version1_file(_grant(grant),locator,expected=expected),grant,locator)
            else:
                answer=_observation(observe_file(_grant(grant),locator,expected=expected),grant,locator)
        elif kind in {'execute_file_create','execute_version1','execute_version2','execute_file2','execute_bundle'}:
            _require(kind==('execute_bundle' if self._bundle else 'execute_version2' if self._version2 else 'execute_file2' if self._file2 else 'execute_version1' if self._version1 else 'execute_file_create'),
                'ntfs.original_closed_role_required')
            _require(set(value)==_COMMON and value['run_id']==self._launch.run_id
                and type(value['intent_digest']) is str
                and _DIGEST.fullmatch(value['intent_digest']) is not None,
                'ntfs.parent_request_binding_mismatch')
            if self._file2 or self._bundle:
                bound = getattr(self._pipe, '_qualification_exchange_deadline_ns', None)
                if bound is not None:
                    _require(bound == _qualification_bulk_deadline_ns(self._launch) and all(test is None for test in
                        (self._prepared_ack_test, self._dynamic_a05_test, self._g01_creation_handle_test)),
                        'ntfs.pipe_exchange_deadline_binding')
                self._qualification_exchange_deadline_ns = bound
                self._file2_exchange_deadline = _deadline() if bound is None else bound
            answer=self._execute(value['intent_digest'],_common={k:value[k] for k in _COMMON})
        elif kind=='recover_bundle':
            _require(set(value)==_COMMON|{'prepared','recovery_context'},'ntfs.parent_request_shape')
            from .bundle_recovery_parent import execute_recovery
            answer=execute_recovery(self,value,{key:value[key]for key in _COMMON})
        elif kind=='finish_without_execution':
            _require(set(value)==_COMMON|{'operation_nonce','installation_digest'}
                and value['run_id']==self._launch.run_id
                and value['operation_nonce']==self._launch.operation_nonce
                and value['installation_digest']==self._launch.installation_digest
                and (value['intent_digest'] is None or (type(value['intent_digest']) is str
                    and _DIGEST.fullmatch(value['intent_digest']) is not None)),
                'ntfs.parent_request_binding_mismatch')
            # Only an actual RO check may attest absence; never infer it from
            # client state or use a planned original as executing handoff data.
            self._launch.verify_no_dispatch_original(value['intent_digest'])
            _require(not self._spawn_attempted and not self._go_attempted
                and self._worker is None and self._worker_count==0,
                'ntfs.parent_finish_after_spawn')
            self._launch.check_runtime()
            self._no_dispatch_finished=True
            answer={'finish_ack_version':'1.0','run_id':self._launch.run_id,
                'intent_digest':value['intent_digest'],'operation_nonce':self._launch.operation_nonce,
                'installation_digest':self._launch.installation_digest,'ingress_state':'consumed',
                'worker_started':False,'worker_spawn_attempted':False,'worker_count':0,
                'required_resources_finalized':True}
        else:
            raise PhaseError('ntfs.parent_operation_forbidden')
        self._usable()
        return {key:value[key] for key in _COMMON},answer

    def _execute(self,intent_digest,*,_common=None):
        from .bootstrap import _is_bundle_recovery_launch
        if _is_bundle_recovery_launch(self._launch):
            from .bundle_recovery_capture import execute_original_with_capture
            return execute_original_with_capture(self,intent_digest,common=_common)
        _require(not self._inspection_only,'ntfs.inspection_only_operation_forbidden')
        _require(self._consumed and not self._spawn_attempted,
            'ntfs.parent_execution_consumed')
        parsed=self._launch.read_original(intent_digest)
        context=parse_json_bytes(parsed.context_bytes)
        effect=parse_json_bytes(parsed.effect_bytes)
        grant=parse_json_bytes(parsed.grant_bytes)
        _require(context['run_id']==self._launch.run_id
            and context['intent_digest']==intent_digest
            and context['operation_nonce']==self._launch.operation_nonce
            and context['installation_digest']==self._launch.installation_digest
            and grant==(self._launch.root_grants if self._version2 else self._launch.root_grant),
            'ntfs.parent_original_binding_mismatch')
        self._after_original_read(parsed,intent_digest)
        # Consume before Popen, READY parsing or any possible GO. Failed spawn
        # is terminal too; no second worker, fallback or replacement process.
        handshake_deadline=self._file2_exchange_deadline if self._file2 or self._bundle else _deadline() if self._version1 or self._version2 else None
        if getattr(self, '_qualification_exchange_deadline_ns', None) is not None:
            _require(time.perf_counter_ns() < handshake_deadline, 'input_stage.deadline')
        self._spawn_attempted=True
        self._worker=self._launch.spawn_worker()
        self._worker_count=1
        witness=pipe=None
        completion=process_fact=None
        primary=None
        secondary=[]
        try:
            witness=WindowsProcessWitness(self._worker)
            pipe=self._launch.worker_pipe(self._worker)
            if getattr(self, '_qualification_exchange_deadline_ns', None) is not None:
                pipe._bind_qualification_exchange_deadline(handshake_deadline)
            token=getattr(self,'_g01_creation_handle_test',None)
            ready_cut=token is not None and token._mcp_rpc is not None
            if not ready_cut:
                self._after_worker_job_bound(self._worker,parsed,handshake_deadline)
            if self._version1 or self._version2 or self._file2 or self._bundle:
                self._launch.send_worker_original(pipe,parsed,_handshake_deadline_ns=handshake_deadline)
            else:
                self._launch.send_worker_original(pipe,parsed)
            if self._bundle:
                early_completion=self._transfer_bundle(pipe,parsed,handshake_deadline,_common)
                from .bundle_execution import validate_bundle_worker_completion
                completion_check=validate_bundle_worker_completion
                if early_completion is None:
                    raw,_=pipe.receive_frame(handshake_deadline,maximum_bytes=512*1024)
                else:raw=early_completion
            elif self._file2:
                self._transfer_file2(pipe,parsed,handshake_deadline,_common)
                from .file2_execution import validate_file2_worker_completion
                completion_check=validate_file2_worker_completion
                raw,_=pipe.receive_frame(handshake_deadline,maximum_bytes=512*1024)
            else:
                raw,_=pipe.receive_frame(handshake_deadline if self._version1 or self._version2 else _deadline(),maximum_bytes=512*1024)
                self._ready_wire=raw
                from .worker import validate_version1_worker_ready,validate_version1_worker_completion
                ready_check=validate_version1_worker_ready if self._version1 else validate_worker_ready
                completion_check=validate_version1_worker_completion if self._version1 else validate_worker_completion
                if self._version2:
                    from .worker import validate_version2_worker_ready,validate_version2_worker_completion
                    ready_check=validate_version2_worker_ready
                    completion_check=validate_version2_worker_completion
                ready_check(raw,context=context,grant_data=grant,effect=effect,
                    content=parsed.content_bytes,expected_pid=self._worker.pid,
                    **({'timestamp':parsed.timestamp} if self._version1 or self._version2 else {}))
                if ready_cut:
                    token.worker_job_bound(self._launch,self._worker,parsed,_ready_wire=raw)
                self._go_attempted=True
                pipe.send_frame(canonical_bytes({'command':'execute_version2' if self._version2 else 'execute_version1' if self._version1 else 'execute_file_create',
                    'context':context}),handshake_deadline if self._version1 or self._version2 else _deadline())
                raw,_=pipe.receive_frame(_deadline(),maximum_bytes=512*1024)
            self._completion_wire=raw
            completion=completion_check(raw,context=context,grant_data=grant,effect=effect,
                expected_pid=self._worker.pid)
        except BaseException as error:
            primary=error
        finally:
            try:
                _require(witness is not None,'ntfs.worker_creation_witness_unavailable')
                process_fact=witness.wait_for_exit(_input_observation_timeout_ms(60000))
                _require(process_fact['worker_exit_established'] is True
                    and process_fact['wait_result']==0 and process_fact['exit_code']==0,
                    'ntfs.worker_exit_not_established')
            except BaseException as error:
                if primary is None:primary=error
                else:secondary.append(error)
            # Only the retained actual HANDLE's positive exit permits ownership
            # finalization. Unknown owners stay retained; never kill/close them
            # and report that as quiescence. The unresolved original blocks GO.
            if process_fact is not None and process_fact['worker_exit_established'] is True:
                try:
                    self._launch.finalize_worker(self._worker,pipe)
                    self._worker_finalized=True
                except BaseException as error:
                    if primary is None:primary=error
                    else:secondary.append(error)
        # Retain structured partial facts BEFORE late RO/runtime/reporting failure.
        # This is transient diagnosis, never a second receipt or success proof.
        partial={'parent_execution_version':context['worker_version'] if self._bundle else '1.3' if self._version2 else '1.2' if self._file2 else '1.1' if self._version1 else '1.0','context':context,'completion':completion,
            'process_witness':process_fact,'owner_finalization':{
                'worker_stdin':'closed' if self._worker_finalized else 'unknown',
                'worker_stdout':'closed' if self._worker_finalized else 'unknown',
                'worker_stderr':'closed' if self._worker_finalized else 'unknown',
                'creation_handle':'closed' if self._worker_finalized else 'unknown','errors':[]},
            'post_observation':None,'ingress_state':'consumed'}
        self._partial_bytes=canonical_bytes(partial)
        version_closed_capture=None
        if self._version1 or self._version2:
            from .version_failure_completion import capture_version_owner_completion
            version_closed_capture=capture_version_owner_completion(partial,go_attempted=self._go_attempted)
        if primary is None:
            try:
                _require(completion is not None and self._worker_finalized,
                    'ntfs.worker_finalization_unknown')
                if self._bundle:
                    from .bundle_observation import observe_bundle
                    from .bundle_execution import validate_bundle_observation
                    after=validate_bundle_observation(observe_bundle(_grant(grant),effect['target']['relative_locator']),
                        grant,effect['target']['relative_locator'])
                elif self._version2:
                    from .version2_observation import observe_version2_triple
                    after=observe_version2_triple(grant,effect)
                elif self._file2:
                    from .file2_execution import observe_file2_file,validate_file2_observation
                    after=observe_file2_file(_grant(grant),effect['target']['relative_locator'])
                    validate_file2_observation(after,grant,effect['target']['relative_locator'])
                elif self._version1:
                    from .version1_observation import observe_version1_file
                    from .parent_result import validate_version1_pair
                    after={'observation_pair_version':'1.0',
                        'current':observe_version1_file(_grant(grant),effect['target']['relative_locator']),
                        'archive':observe_version1_file(_grant(grant),effect['archive_target']['relative_locator'])}
                    validate_version1_pair(after,grant,effect)
                else:
                    after=observe_file(_grant(grant),effect['target']['relative_locator'])
                    _observation(after,grant,effect['target']['relative_locator'])
                partial['post_observation']=after
                self._partial_bytes=canonical_bytes(partial)
                self._launch.check_runtime()
            except BaseException as error:primary=error
        if primary is not None:
            from .uncertainty import _diagnostic
            partial['owner_finalization']['errors']=[_diagnostic(primary),*[_diagnostic(e) for e in secondary]]
            self._partial_bytes=canonical_bytes(partial)
            for error in secondary:
                try:primary.add_note('Native parent secondary: '+type(error).__name__)
                except BaseException:pass
            def captured(raw):
                if raw is None:return None
                from ...canonical import digest_bytes
                return {'sha256':digest_bytes(raw),'length':len(raw),
                    'bytes_base64':base64.b64encode(raw).decode('ascii')}
            failure_details={
                'parent_partial':parse_json_bytes(self._partial_bytes),
                'worker_ready_wire':captured(self._ready_wire),
                'worker_completion_wire':captured(self._completion_wire),
                'possible_dispatch':self._go_attempted,'retry_authorized':False}
            if version_closed_capture is not None:
                failure_details.update(capture_version='1.3',version_closed_completion=version_closed_capture)
            raise PhaseError('ntfs.parent_execution_unresolved',details=failure_details) from primary
        return partial

    def _after_original_read(self,parsed,intent_digest):
        """Optional exact test token, after genuine read/binding, before spawn.

        Ordinary owners have no token. This does not change a Core intent,
        admit a storage route, infer an outcome or rearm a worker/GO slot.
        """
        token=getattr(self,'_dynamic_a05_test',None)
        if token is None:return
        from .dynamic_a05_test import _DynamicA05Test
        if type(token) is not _DynamicA05Test:
            from .staged_dynamic_a05 import _StagedDynamicA05Test
            _require(type(token) is _StagedDynamicA05Test,'ntfs.dynamic_a05_test_role_required')
        token.original_read_complete(self._launch,parsed,intent_digest,
            _exchange_deadline_ns=self._file2_exchange_deadline)

    def _transfer_file2(self,pipe,parsed,deadline,common):
        """One owned exchange, bounded data forwarding; no worker/GO retry.

        The ALL-RO original endpoint has already ACTUALLY exited before this
        worker was spawned. Parent data checks supplement, never replace, the
        worker's complete first pass and per-chunk replay verification.
        """
        from .file2_stream import _File2TwoPassReceiver,_CHUNK,_MAX_FRAME,_token,_file2_binary_chunks_for_contract
        from .file2_execution import _file2_header,validate_file2_worker_ready
        from ...canonical import digest_bytes
        _require(type(deadline) is int and type(common) is dict,'ntfs.file2_owned_deadline_required')
        context=parse_json_bytes(parsed.context_bytes)
        compact={k:context[k] for k in ('run_id','intent_digest','installation_digest','operation_nonce')}
        receiver=_File2TwoPassReceiver(context_bytes=canonical_bytes(compact),
            channel_id=self._launch.channel_id,content_digest=parsed.content_digest,
            content_length=parsed.content_length,
            _binary_chunks=_file2_binary_chunks_for_contract(self._launch.manifest['contract']))
        count=(parsed.content_length+_CHUNK-1)//_CHUNK
        for _ in range(count+2):
            raw,_=self._pipe.receive_frame(deadline,maximum_bytes=_MAX_FRAME)
            _require(receiver.feed(raw) is None,'ntfs.file2_sequence_unavailable')
            pipe.send_frame(raw,deadline)
        ready_token=receiver.ready_frame()
        raw,_=pipe.receive_frame(deadline,maximum_bytes=16384)
        self._ready_wire=raw
        ready=validate_file2_worker_ready(raw,projection=parsed,
            channel_id=self._launch.channel_id,expected_pid=self._worker.pid)
        _require(canonical_bytes(ready['ready_token'])==ready_token,'ntfs.file2_ready_mismatch')
        self._pipe.send_frame(canonical_bytes(common|{'ok':True,'value':{
            'file2_stage':'ready','worker_ready':ready},'error':None}),deadline)
        rewound,_=self._pipe.receive_frame(deadline,maximum_bytes=16384)
        receiver.accept_rewound(rewound)
        header_digest=digest_bytes(_file2_header(parsed,self._launch.channel_id))
        go=_token(header_digest,'go')
        receiver.accept_go(go)
        self._go_attempted=True  # BEFORE sole GO can leave. Never reset or retry.
        pipe.send_frame(canonical_bytes({'command':'execute_file2','context':context,
            'rewound_token':parse_json_bytes(rewound),'go_token':parse_json_bytes(go)}),deadline)
        for _ in range(count+1):
            raw,_=self._pipe.receive_frame(deadline,maximum_bytes=_MAX_FRAME)
            receiver.feed(raw)  # Validate before forwarding to the worker.
            pipe.send_frame(raw,deadline)
        receiver.finish()

    def _transfer_bundle(self,pipe,parsed,deadline,common):
        from .bundle_stream import _BundleTwoPassReceiver,_bundle_token,_bundle_binary_chunks_for_original
        from .bundle_execution import _bundle_projection_value,_bundle_wire_header,validate_bundle_worker_ready
        from .bootstrap import _is_bundle_recovery_launch
        from ...bundle import parse_manifest
        _require(type(deadline) is int and type(common) is dict,'ntfs.bundle_owned_deadline_required')
        value=_bundle_projection_value(parsed);context=value['context'];manifest=parse_manifest(parsed.manifest_bytes)
        compact={k:context[k]for k in ('run_id','intent_digest','installation_digest','operation_nonce')}
        receiver=_BundleTwoPassReceiver(context_bytes=canonical_bytes(compact),
            channel_id=self._launch.channel_id,manifest_bytes=parsed.manifest_bytes,
            _binary_chunks=_bundle_binary_chunks_for_original(self._launch.manifest,parsed.contract_bytes))
        frames=2+sum((m['length']+256*1024-1)//(256*1024)+2 for m in manifest['members'])
        for _ in range(frames):
            raw,_=self._pipe.receive_frame(deadline,maximum_bytes=2*1024**2)
            _require(receiver.feed(raw) is None,'ntfs.bundle_first_pass_release')
            pipe.send_frame(raw,deadline)
        ready_token=receiver.ready_frame()
        raw,_=pipe.receive_frame(deadline,maximum_bytes=16384);self._ready_wire=raw
        ready=validate_bundle_worker_ready(raw,projection=parsed,channel_id=self._launch.channel_id,
            expected_pid=self._worker.pid)
        _require(canonical_bytes(ready['ready_token'])==ready_token,'ntfs.bundle_ready_mismatch')
        self._pipe.send_frame(canonical_bytes(common|{'ok':True,'value':{
            'bundle_stage':'ready','worker_ready':ready},'error':None}),deadline)
        rewound,_=self._pipe.receive_frame(deadline,maximum_bytes=16384)
        receiver.accept_rewound(rewound)
        go=_bundle_token(_bundle_wire_header(parsed,self._launch.channel_id),'go')
        receiver.accept_go(go)
        self._go_attempted=True
        pipe.send_frame(canonical_bytes({'command':'execute_bundle','context':context,
            'rewound_token':parse_json_bytes(rewound),'go_token':parse_json_bytes(go)}),deadline)
        frames=1+sum((m['length']+256*1024-1)//(256*1024)+1 for m in manifest['members'])
        for _ in range(frames):
            raw,_=self._pipe.receive_frame(deadline,maximum_bytes=2*1024**2)
            receiver.feed(raw);pipe.send_frame(raw,deadline)
        receiver.finish()
        if context['worker_version']=='1.5':
            from .bundle_prepared import validate_prepared_message
            raw,_=pipe.receive_frame(deadline,maximum_bytes=512*1024)
            candidate=parse_json_bytes(raw,maximum_bytes=512*1024)
            if type(candidate) is dict and 'worker_completion_version' in candidate:
                # A bound negative completion without a stage is still validated
                # by the common completion/process-witness path above.
                return raw
            _require(canonical_bytes(candidate)==raw,'ntfs.bundle_prepared_binding_mismatch')
            message=validate_prepared_message(candidate,projection=parsed,
                channel_id=self._launch.channel_id,expected_pid=self._worker.pid)
            if _is_bundle_recovery_launch(self._launch):
                self._bundle_ack_relay_entered=True
            self._pipe.send_frame(canonical_bytes(common|{'ok':True,'value':{
                'bundle_stage':'prepared','prepared':message},'error':None}),deadline)
            ack_raw,_=self._pipe.receive_frame(deadline,maximum_bytes=32768)
            self._relay_prepared_ack(pipe,message,ack_raw,deadline)

    def _relay_prepared_ack(self,pipe,message,ack_raw,deadline):
        from .bundle_prepared import validate_prepared_ack
        validate_prepared_ack(ack_raw,message=message)
        test=getattr(self,'_prepared_ack_test',None)
        if test is not None:
            _require(type(test) is _FailFirstPreparedAck,'ntfs.prepared_ack_test_role_required')
            if test._refuse_ack:
                _require(type(pipe) is WindowsPipeFrames and self._worker is self._launch._worker
                    and pipe._streams[0] is self._worker.stdout and pipe._streams[1] is self._worker.stdin
                    and self._bundle_ack_relay_entered is True and self._go_attempted is True
                    and type(deadline) is int and deadline==self._file2_exchange_deadline,
                    'ntfs.prepared_ack_test_role_required')
                from .uncertainty import _diagnostic
                refused,details=test.refusal_frame(self._launch,message,ack_raw)
                try:
                    progress=pipe.send_frame(refused,deadline)
                    _require(progress['wire_bytes']==progress['expected_wire_bytes']==len(refused)+10,
                        'ntfs.prepared_ack_test_frame_unproven')
                except BaseException as error:
                    raise PhaseError('ntfs.test_prepared_ack_refusal_unproven',
                        details=details|{'transport':_diagnostic(error)}) from error
                raise PhaseError('ntfs.test_prepared_ack_refusal_frame_sent',
                    details=details|{'wire_bytes':progress['wire_bytes']})
            test.fail(self._launch,message,ack_raw)
        pipe.send_frame(ack_raw,deadline)

    def serve(self, *, _inspection_deadline_ns=None, _bulk_core_deadline_ns=None):
        """Core requests and its final serialized response share owned framing.

        Stdout is only control; no concurrent stderr result drainer or queue.
        Core's final response is delivery, not a second canonical receipt. The
        bootstrap keeps all accepted code immutable until these processes exit.
        """
        from .bootstrap import _is_bundle_recovery_launch
        received_core_frame = False
        pipe_boundary = None
        root_refusal = None
        try:
            if _inspection_deadline_ns is not None:
                _require(self._inspection_only and _active_input_deadline_ns() == _inspection_deadline_ns,
                    'ntfs.fixed_inspection_role_required')
            if _bulk_core_deadline_ns is not None:
                from .input_stage import _qualification_bulk_deadline_ns
                _require(_inspection_deadline_ns is None and not self._inspection_only
                    and type(_bulk_core_deadline_ns) is int
                    and _qualification_bulk_deadline_ns(self._launch) == _bulk_core_deadline_ns,
                    'ntfs.pipe_exchange_deadline_binding')
            attribute_pipe = not self._inspection_only and _active_input_deadline_ns() is not None
            while True:
                _require(self._owner==(os.getpid(),threading.get_ident()) and not self._finished,
                    'ntfs.parent_unavailable')
                self._launch.check_runtime()
                if attribute_pipe:
                    pipe_boundary = (_InputExecutePipeBoundary.LATER_RECEIVE if received_core_frame
                        else _InputExecutePipeBoundary.FIRST_RECEIVE)
                if _inspection_deadline_ns is not None:
                    raw,_=self._pipe._receive_inspection_frame(_inspection_deadline_ns)
                elif _bulk_core_deadline_ns is not None and not self._failed:
                    raw,_=self._pipe._receive_bulk_core_frame(_bulk_core_deadline_ns)
                else:
                    raw,_=self._pipe.receive_frame(_deadline())
                pipe_boundary = None
                received_core_frame = True
                value=parse_json_bytes(raw,maximum_bytes=2*1024**2)
                if root_refusal is not None:
                    result = value.get('result') if type(value) is dict else None
                    _require(type(result) is dict and value.get('protocol') == 'phase.native.command'
                        and value.get('version') in {'1.0', '1.1'}
                        and result.get('command') == 'inspect'
                        and result.get('error') == root_refusal and result.get('success') is False
                        and value.get('exit_code') == 10,
                             'ntfs.inspection_delivery_unresolved')
                if type(value) is dict and value.get('protocol')=='phase.native.command':
                    # Admission rejection may precede any control request. An
                    # attempted execution still requires its consumed slot.
                    _require(not self._spawn_attempted or self._consumed,
                        'ntfs.parent_execution_unresolved')
                    self._consumed=True
                    from .parent_result import _native_file_result_mode, validate_native_file_result_delivery
                    if value.get('version')=='1.4':
                        from .recovery_frontdoor import validate_observe_delivery
                        _require(self._inspection_only and not self._spawn_attempted and not self._go_attempted
                            and self._worker is None and type(self._worker_count)is int and self._worker_count==0,
                            'recovery.readonly_worker_forbidden')
                        validate_observe_delivery(value,self._launch)
                        if self._failed:
                            _require(value['result']['success']is False
                                and value['result']['inspection_required']is True and value['result']['exit_code']==40,
                                'recovery.native_uncertainty_delivery_required')
                        self._finished=True
                        return value
                    if value.get('version')=='1.2':
                        _require(_is_bundle_recovery_launch(self._launch)
                            and not self._inspection_only,'recovery.closed_native_role_required')
                        from .bundle_recovery_entrypoint import validate_delivery
                        validate_delivery(value,self._launch)
                        if self._failed or (self._spawn_attempted and not self._worker_finalized):
                            _require(value['result']['success'] is False
                                and value['result']['inspection_required'] is True
                                and value['result']['exit_code']==40,
                                'recovery.native_uncertainty_delivery_required')
                        self._finished=True
                        return value
                    invocation=getattr(self._launch,'invocation',None)
                    request=invocation.get('request') if type(invocation) is dict else None
                    from .parent_result import _native_bundle_result_mode,validate_native_bundle_result_delivery
                    expects_bundle=_native_bundle_result_mode(request)
                    expects_result=_native_file_result_mode(request)
                    if expects_bundle or value.get('version')=='1.3' or 'bundle_manifest'in value:
                        _require(self._inspection_only and expects_bundle,
                            'ntfs.bundle_result_request_version_required')
                        from ...installation import _native_read_binding_for_launch
                        binding=_native_read_binding_for_launch(self._launch)
                        validate_native_bundle_result_delivery(value,request=request,
                            run_id=self._launch.run_id,channel_id=self._launch.channel_id,
                            read_binding=binding,expected_manifest_digest=self._launch.installation_digest,
                            registry=binding.registry)
                        _require(canonical_bytes(value)==raw,'ntfs.parent_command_binding_mismatch')
                    elif expects_result or value.get('version')=='1.1' or 'canonical_result' in value:
                        _require(self._inspection_only and expects_result,
                            'ntfs.file_result_request_version_required')
                        from ...installation import _native_registry_for_launch
                        registry=_native_registry_for_launch(self._launch)
                        validate_native_file_result_delivery(value,request=request,
                            run_id=self._launch.run_id,channel_id=self._launch.channel_id,
                            manifest_bytes=self._launch._manifest_bytes,
                            expected_manifest_digest=self._launch.installation_digest,registry=registry)
                        _require(canonical_bytes(value)==raw,'ntfs.parent_command_binding_mismatch')
                    else:
                        _require(set(value)=={'protocol','version','channel_id','run_id','result','exit_code'}
                            and value['version']=='1.0' and value['channel_id']==self._launch.channel_id
                            and value['run_id']==self._launch.run_id
                            and type(value['result']) is dict and type(value['exit_code']) is int
                            and value['result'].get('exit_code')==value['exit_code']
                            and canonical_bytes(value)==raw,'ntfs.parent_command_binding_mismatch')
                    _require_command_run_binding(value['result'],self._launch.run_id)
                    if (value['result'].get('run_id') is None
                            and value['result'].get('stage3_command_result_version')=='1.0'):
                        # Only THIS owner can establish no native worker/GO.
                        # Even a finalized worker forbids an unscoped refusal.
                        _require(self._spawn_attempted is False and self._go_attempted is False
                            and self._worker is None and type(self._worker_count) is int
                            and self._worker_count==0,'ntfs.parent_command_binding_mismatch')
                    if self._inspection_only:
                        _require(not self._failed and self._consumed
                            and not self._spawn_attempted and not self._go_attempted
                            and self._worker is None and self._worker_count==0,
                            'ntfs.inspection_delivery_unresolved')
                        _require(value['result'].get('command')=='inspect',
                            'ntfs.parent_command_binding_mismatch')
                        from ...command_result import validate_command_result
                        from ...installation import _native_registry_for_launch
                        validate_command_result(value['result'],_native_registry_for_launch(self._launch))
                    if self._failed or (self._spawn_attempted and not self._worker_finalized):
                        result=value['result']
                        _require(result.get('stage3_command_result_version')=='1.2'
                            and result.get('success') is False
                            and result.get('inspection_required') is True
                            and result.get('retry_authorized') is False
                            and type(result.get('exit_code')) is int and result['exit_code']==40
                            and value['exit_code']==40,
                            'ntfs.parent_uncertainty_delivery_required')
                    from .parent_result import _require_version1_inspection_delivery
                    _require_version1_inspection_delivery(value['result'], request=request,
                        run_id=self._launch.run_id, inspection_only=self._inspection_only)
                    self._finished=True
                    # Ingress is consumed. The retained process owner performs
                    # the sole strict pipe seal after it establishes actual exit.
                    # Sealing here would make that checked finalization fail.
                    return value
                _require(not self._failed,'ntfs.parent_delivery_only')
                try:
                    common,answer=self._request(raw)
                except BaseException as error:
                    # ONE closed negative response, then delivery only. Never
                    # parse another GO, retry a worker or return a positive ACK.
                    exact_root_refusal = (
                        self._inspection_only and self._file2 and self._channel_version == '1.3'
                        and value.get('kind') == 'observe_file'
                        and type(error) is PhaseError and error.code == 'ntfs.granted_root_identity_mismatch'
                        and error.details == {} and self._worker_count == 0
                    )
                    if exact_root_refusal:
                        root_refusal = error.code
                    else:
                        self._failed = True
                    from .uncertainty import _diagnostic
                    record=_diagnostic(error)
                    common={key:value[key] for key in _COMMON} if _COMMON<=set(value) else None
                    _require(common is not None,'ntfs.parent_request_shape')
                    details=(error.details if isinstance(error,PhaseError) else {'primary':record})
                    remote={'code':getattr(error,'code',None) or 'ntfs.parent_operation_unresolved',
                        'message':'Native parent operation unresolved; inspect original, no retry',
                        'details':details}
                    response=common|{'ok':False,'value':None,'error':remote}
                else:
                    response=common|{'ok':True,'value':answer,'error':None}
                response_deadline=(self._file2_exchange_deadline if (self._file2 or self._bundle)
                    and value.get('kind') in {'execute_file2','execute_bundle'} else _deadline())
                if (_is_bundle_recovery_launch(self._launch)
                        and value.get('kind') in {'execute_bundle','recover_bundle'} and hasattr(self,'_terminal_reply_deadline')):
                    from .bundle_recovery_terminal import windows_terminal
                    terminal_reply_deadline=self._terminal_reply_deadline
                    del self._terminal_reply_deadline
                    windows_terminal(self._pipe,sending=True,raw=canonical_bytes(response),
                        deadline_ns=terminal_reply_deadline,maximum_bytes=2*1024**2)
                else:
                    if attribute_pipe and response['ok'] is True and value.get('kind') == 'observe_file':
                        pipe_boundary = _InputExecutePipeBoundary.OBSERVATION_REPLY
                    self._pipe.send_frame(canonical_bytes(response),response_deadline)
                    pipe_boundary = None
        except BaseException as error:
            self._failed=True
            # Keep the same error and sticky owner. This annotation grants no retry.
            if pipe_boundary is not None and type(error) is PhaseError and error.code == 'ntfs.pipe_frame_unknown':
                error._input_execute_pipe_boundary = pipe_boundary
            # Never fabricate a positive ACK or recover the control stream.
            raise
