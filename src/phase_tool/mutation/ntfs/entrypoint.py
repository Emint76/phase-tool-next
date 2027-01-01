"""DRAFT fixed role entrypoints; all publication stays in PhaseApplication/Core.
The accepted external launcher owns cold source-wheel lifetime and stdio.
No ordinary CLI fallback, new journal, receipt, target copy or recovery verb.
"""
from __future__ import annotations
from .owner_directory_launch import _owner_directory_installation_arguments
from .input_stage import _cap_input_deadline,_input_observation_timeout_ms
import base64
import io
import os
from pathlib import Path
import select
import stat
import sys
import time

from ...canonical import canonical_bytes,parse_json_bytes
from ...errors import PhaseError
from .native import _require


def _windows_stdio():
    from .windows_pipe import WindowsPipeFrames
    reader=sys.stdin.buffer
    if type(reader) is not io.FileIO:reader=reader.raw
    writer=sys.stdout.buffer
    _require(type(reader) is io.FileIO and type(writer) is io.FileIO,
        'ntfs.exact_open_fileio_required')
    import msvcrt
    for stream in (reader,writer):
        msvcrt.setmode(stream.fileno(),os.O_BINARY)  # Own startup CRT stdio, before borrowing.
        os.set_blocking(stream.fileno(),False)
    return WindowsPipeFrames(reader,writer)


def _close_worker_stdio(primary):
    errors=[]
    for stream in (sys.stdin,sys.stdout,sys.stderr):
        try:
            stream.close()
            _require(stream.closed,'ntfs.worker_stdio_finalization_unknown')
        except BaseException as error:errors.append(error)
    if primary is None and errors:primary=errors.pop(0)
    if primary is not None:
        for error in errors:
            try:primary.add_note('Native worker stdio close: '+type(error).__name__)
            except BaseException:pass
        raise primary


def run_native_worker(launch,original,initial_pipe,*,_transfer_deadline_ns=None,
        _qualification_exchange_deadline=False):
    """Only accepted Popen parent provides this owned stdin; no public service."""
    from .worker import run_file_create_worker
    _require(not launch._inspection_only, 'ntfs.inspection_only_operation_forbidden')
    _require(type(_qualification_exchange_deadline) is bool and
        (not _qualification_exchange_deadline or launch._file2 or getattr(launch,'_bundle',False)),
        'ntfs.qualification_worker_exchange_scope')
    launch.check_runtime()
    exchange={'_qualification_exchange_deadline':True} if _qualification_exchange_deadline else {}
    if getattr(launch,'_bundle',False):
        return _run_bundle_worker_transfer(launch,original,initial_pipe,_transfer_deadline_ns,**exchange)
    if launch._file2:
        return _run_file2_worker_transfer(launch,original,initial_pipe,_transfer_deadline_ns,**exchange)
    if launch._version2:
        return _run_version1_worker_transfer(launch,original,initial_pipe,_transfer_deadline_ns,_version2=True)
    if launch._version1:
        return _run_version1_worker_transfer(launch,original,initial_pipe,_transfer_deadline_ns)
    _require(type(original) is dict and set(original)=={'native_worker_original_version','context',
        'grant','effect','content_base64','timestamp','channel_id'}
        and original['native_worker_original_version']=='1.0'
        and original['grant']==launch.root_grant
        and original['channel_id']==launch.channel_id
        and original['context']['run_id']==launch.run_id
        and original['context']['operation_nonce']==launch.operation_nonce
        and original['context']['installation_digest']==launch.installation_digest,
        'ntfs.worker_original_binding_mismatch')
    content=base64.b64decode(original['content_base64'],validate=True)
    _require(len(content)<=1024**2,'mechanism.content_too_large')
    primary=None
    try:
        from .windows_pipe import WindowsPipeFrames
        _require(type(initial_pipe) is WindowsPipeFrames,
            'ntfs.exact_worker_initial_pipe_required')
        pipe=initial_pipe
        launch.check_runtime()  # Full actual imported physical graph before any READY/GO.
        run_file_create_worker(pipe,original['context'],original['grant'],original['effect'],
            content,original['timestamp'])
        launch.check_runtime()
    except BaseException as error:primary=error
    _close_worker_stdio(primary)
    return 0


def _linux_stdio_identity():
    _require(sys.platform.startswith('linux'),'ntfs.linux_channel_required')
    for fd in (0,1):
        info=os.fstat(fd)
        _require(stat.S_ISFIFO(info.st_mode) and not os.isatty(fd),'ntfs.pipe_stdio_required')
        os.set_blocking(fd,False)  # Own fresh process stdio, BEFORE channel borrows it.
    from .channel import LinuxNativeChannel
    return tuple(LinuxNativeChannel._pipe(fd) for fd in (0,1))


def _deliver_linux_frame(value,identities,*,_deadline=None):
    """Delivery only after the authority's irreversible seal; cannot dispatch.

    Reuses existing frame shape/readiness/pipeline checks without reopening a
    sealed channel, resetting flags or claiming EOF/cancellation/process exit.
    A partial/failed send is unknown delivery; never ordinary no-effect failure.
    """
    from .channel import LinuxNativeChannel
    from .exchange_deadline import linux_exchange_deadline_ns,linux_frame_deadline
    raw=canonical_bytes(value)
    _require(0<len(raw)<=2*1024**2,'ntfs.channel_frame_limit')
    wire=f'{len(raw):08x}\n'.encode('ascii')+raw+b'\n'
    offset=0
    qualified=linux_exchange_deadline_ns()
    if qualified is None:
        deadline=time.monotonic()+30 if _deadline is None else _deadline
    else:
        _require(_deadline is None and time.monotonic_ns()<qualified,'ntfs.channel_deadline_expired')
        deadline=linux_frame_deadline(qualified/1_000_000_000)
    _require(type(deadline) is float and 0 < deadline-time.monotonic() <= 30,
        'ntfs.channel_deadline_expired')
    while offset<len(wire):
        _require(tuple(LinuxNativeChannel._pipe(fd) for fd in (0,1))==identities,
            'ntfs.channel_descriptor_changed')
        LinuxNativeChannel._ready(1,True,deadline)
        _require(tuple(LinuxNativeChannel._pipe(fd) for fd in (0,1))==identities,
            'ntfs.channel_descriptor_changed')
        if qualified is not None:
            _require(time.monotonic_ns()<qualified and time.monotonic()<deadline,
                'ntfs.channel_deadline_expired')
        try:count=os.write(1,wire[offset:offset+65536])
        except BlockingIOError:continue
        _require(count>0,'ntfs.channel_write_no_progress')
        offset+=count
        _require(time.monotonic()<deadline,'ntfs.channel_deadline_expired')
    if qualified is not None:
        _require(time.monotonic_ns()<qualified,'ntfs.channel_deadline_expired')


def run_native_core(launch):
    from .exchange_deadline import linux_exchange_deadline_ns
    _require(not launch._inspection_only, 'ntfs.inspection_only_operation_forbidden')
    qualified=linux_exchange_deadline_ns()
    if qualified is not None:
        _require(launch.invocation['request'].get('operation')=='execute'
            and 'native_staged_publication_request_version' in launch.invocation['request'],
            'ntfs.qualification_linux_exchange_scope')
        _require(time.monotonic_ns()<qualified,'ntfs.channel_deadline_expired')
    if launch.invocation['request'].get('operation')=='continue_version':
        from .recovery_frontdoor import run_version_continuation_core
        return run_version_continuation_core(launch)
    from .bootstrap import _is_bundle_recovery_launch
    if (_is_bundle_recovery_launch(launch)
            and launch.invocation['request'].get('operation')=='recover_publication'):
        from .bundle_recovery_entrypoint import run_recovery_core
        return run_recovery_core(launch)
    from ...application import PhaseApplication
    from ...command_result import validate_command_result
    from ...installation import (_native_registry_for_launch,
        _native_installation_for_manifest)
    from .uncertainty import _NativeLifecycleUnresolved
    launch.check_runtime()
    identities=_linux_stdio_identity()
    request=launch.invocation['request']
    prepared_request = (type(request) is dict and set(request)=={'operation','candidate_path','input_paths',
        'expected_inputs','maximum_candidate_bytes'}
        and request['operation'] in {'validate','plan','execute'}
        and type(request['candidate_path']) is str and type(request['input_paths']) is dict
        and all(type(k) is str and type(v) is str for k,v in request['input_paths'].items())
        and type(request['maximum_candidate_bytes']) is int
        and 0<request['maximum_candidate_bytes']<=1024**2)
    publication_request = (type(request) is dict and set(request)=={'operation',
        'native_file_publication_request_version','source_locator','target_locator','request_id','expected_digest'}
        and request['operation']=='execute' and request['native_file_publication_request_version']=='1.0'
        and all(type(request[k]) is str for k in ('source_locator','target_locator','request_id'))
        and (request['expected_digest'] is None or type(request['expected_digest']) is str))
    version1_publication_request = (type(request) is dict and set(request)=={'operation',
        'native_version1_publication_request_version','source_locator','target_locator',
        'request_id','expected_current_digest','expected_digest'}
        and request['operation']=='execute' and request['native_version1_publication_request_version']=='1.0'
        and all(type(request[k]) is str for k in ('source_locator','target_locator',
            'request_id','expected_current_digest'))
        and (request['expected_digest'] is None or type(request['expected_digest']) is str))
    bundle_publication_request=(type(request)is dict and 'native_bundle_publication_request_version'in request)
    if bundle_publication_request:
        from .parent_result import _require_native_bundle_publication_request
        _require(getattr(launch,'_bundle',False),'ntfs.original_bundle_effect_required')
        _require_native_bundle_publication_request(request)
    staged_request=type(request)is dict and 'native_staged_publication_request_version'in request
    if staged_request:
        from .input_stage import _scope_for_launch,_require_staged_publication_request
        scope,role,scope_digest=_scope_for_launch(launch)
        _require_staged_publication_request(request,role=role)
        if qualified is not None:
            _require(role in {'File2','Bundle1','Bundle2'},'ntfs.qualification_linux_exchange_scope')
    _require(prepared_request or publication_request or version1_publication_request or bundle_publication_request or staged_request,
        'ntfs.fixed_native_request_required')
    # Resolve fixed packaged generation before any native role/channel. Profile
    # admission still refuses the unqualified candidate, even empty requirements.
    registry=_native_registry_for_launch(launch)
    try:
        history_bytes,history_digest=getattr(launch,'history_manifest_set',(None,None))
        registry,installation=_native_installation_for_manifest(manifest_bytes=launch._manifest_bytes,
            expected_manifest_digest=launch.installation_digest,run_id=launch.run_id,
            operation_nonce=launch.operation_nonce,channel_id=launch.channel_id,
            history_manifest_set_bytes=history_bytes,history_manifest_set_digest=history_digest,
            _experimental_admission_context=getattr(launch,'_experimental_admission_context',None),
            **_owner_directory_installation_arguments(launch))
    except (PhaseError,OSError,ValueError) as error:
        # ONLY this pre-installation boundary is a known ordinary refusal.
        # No Core lifecycle, native request or evidence reservation has begun.
        response=PhaseApplication(registry=registry)._failure(request['operation'],error)
    else:
        app=PhaseApplication(registry=registry,installation=installation)
        manifest=launch.manifest
        if staged_request:
            from .preparation import _prepare_staged_publication
            if qualified is not None:
                _require(time.monotonic_ns()<qualified,'ntfs.channel_deadline_expired')
            try:
                candidate_path,inputs,expected,candidate_bytes=_prepare_staged_publication(app,launch,request)
            except (PhaseError,OSError,ValueError)as error:
                response=app._failure('execute',error)
            else:
                if qualified is not None:
                    _require(time.monotonic_ns()<qualified,'ntfs.channel_deadline_expired')
                response=app.run('execute',contract_binding=manifest['contract']['id']+'@'+manifest['contract']['version'],
                    contract_digest=manifest['contract']['package_digest'],candidate_path=candidate_path,
                    evidence_root=Path(manifest['evidence_root']),run_id=launch.run_id,input_paths=inputs,
                    root_bindings={k:Path(v)for k,v in manifest['root_projections'].items()},
                    expected_inputs=expected,_expected_candidate_bytes=candidate_bytes)
        elif bundle_publication_request:
            response=app.execute_native_bundle_publication(source_locator=request['source_locator'],
                target_locator=request['target_locator'],request_id=request['request_id'],members=request['members'])
        elif publication_request:
            from .preparation import _prepare_file_publication
            try:
                candidate_path, inputs, expected, candidate_bytes = _prepare_file_publication(app,
                    source_locator=request['source_locator'], target_locator=request['target_locator'],
                    request_id=request['request_id'], expected_digest=request['expected_digest'])
            except (PhaseError,OSError,ValueError) as error:
                # Preparation ONLY: no Core call, channel request, worker or GO.
                # The real parent independently checks all four no-effect facts.
                response=app._failure('execute',error)
            else:
                # Never catch a Core result/failure as an early preparation error.
                response=app.run('execute',contract_binding=manifest['contract']['id']+'@'+manifest['contract']['version'],
                    contract_digest=manifest['contract']['package_digest'],candidate_path=candidate_path,
                    evidence_root=Path(manifest['evidence_root']),run_id=launch.run_id,
                    input_paths=inputs,root_bindings={k:Path(v) for k,v in manifest['root_projections'].items()},
                    expected_inputs=expected,_expected_candidate_bytes=candidate_bytes)
        elif version1_publication_request:
            from .preparation import _prepare_version1_publication
            try:
                candidate_path, inputs, expected, candidate_bytes = _prepare_version1_publication(app,
                    source_locator=request['source_locator'], target_locator=request['target_locator'],
                    request_id=request['request_id'], expected_current_digest=request['expected_current_digest'],
                    expected_digest=request['expected_digest'])
            except (PhaseError,OSError,ValueError) as error:
                # Preparation only. Core errors cannot become pre-write refusals.
                response=app._failure('execute',error)
            else:
                response=app.run('execute',contract_binding=manifest['contract']['id']+'@'+manifest['contract']['version'],
                    contract_digest=manifest['contract']['package_digest'],candidate_path=candidate_path,
                    evidence_root=Path(manifest['evidence_root']),run_id=launch.run_id,
                    input_paths=inputs,root_bindings={k:Path(v) for k,v in manifest['root_projections'].items()},
                    expected_inputs=expected,_expected_candidate_bytes=candidate_bytes)
        else:
            expected=request['expected_inputs']
            if expected is not None:
                _require(type(expected) is dict and all(type(v) is list and len(v)==2
                    and type(v[0]) is str and type(v[1]) is int and v[1]>=0 for v in expected.values()),
                    'ntfs.fixed_native_request_required')
                expected={k:tuple(v) for k,v in expected.items()}
            # Core owns capture/freeze, intent, common/per-key locks, effect,
            # validation, ONE proof/receipt and original-intent recovery barrier.
            from .common_flock_test import _expected_prepared_candidate
            expected_candidate=_expected_prepared_candidate(launch)
            candidate_binding={} if expected_candidate is None else {'_expected_candidate_bytes':expected_candidate}
            response=app.run(request['operation'],contract_binding=manifest['contract']['id']+'@'+manifest['contract']['version'],
                contract_digest=manifest['contract']['package_digest'],candidate_path=Path(request['candidate_path']),
                evidence_root=Path(manifest['evidence_root']),run_id=launch.run_id,
                input_paths={k:Path(v) for k,v in request['input_paths'].items()},
                root_bindings={k:Path(v) for k,v in manifest['root_projections'].items()},
                maximum_candidate_bytes=request['maximum_candidate_bytes'],expected_inputs=expected,**candidate_binding)
    # Use EXACT installed registry. The ordinary default CLI writer must never
    # recast a post-dispatch render/schema/delivery failure as mutationFalse.
    validate_command_result(response.payload,registry)
    launch.check_runtime()
    _deliver_linux_frame({'protocol':'phase.native.command','version':'1.0','channel_id':launch.channel_id,
        'run_id':launch.run_id,'result':response.payload,'exit_code':response.exit_code},identities)
    return response.exit_code


def _native_file_inspection_expectations(request):
    """Pure closed caller assertions; no paths, code identity or admission I/O."""
    if type(request) is dict and request == {'operation': 'inspect'}:
        return {}
    _require(type(request) is dict and set(request) == {'operation',
        'native_file_publication_inspection_request_version', 'request_id',
        'target_locator', 'expected_digest', 'expected_receipt_digest'}
        and request['operation'] == 'inspect'
        and type(request['native_file_publication_inspection_request_version']) is str
        and request['native_file_publication_inspection_request_version'] in {'1.0', '1.1'},
        'ntfs.fixed_native_request_required')
    import re
    from ...paths import safe_relative_locator
    from ...canonical import profile_digest
    from ...publish_file import _file_publication_candidate
    request_id = request['request_id']
    _require(type(request_id) is str and len(request_id) <= 128
        and re.fullmatch(r'[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*', request_id),
        'publish_file.invalid_request_id')
    _require(type(request['target_locator']) is str, 'ntfs.fixed_native_request_required')
    locator = safe_relative_locator(request['target_locator'])
    def digest(value):
        return type(value) is str and re.fullmatch(r'sha256:[0-9a-f]{64}', value) is not None
    _require(digest(request['expected_receipt_digest']), 'ntfs.invalid_expected_receipt_digest')
    expected = request['expected_digest']
    _require(expected is None or digest(expected), 'publish_file.invalid_expected_digest')
    candidate, _ = _file_publication_candidate(request_id, locator)
    result = {'_expected_candidate_digest': profile_digest('candidate', candidate),
        '_expected_receipt_digest': request['expected_receipt_digest']}
    if expected is not None:
        result['_expected_frozen_input'] = ('payload', expected)
    return result


def _native_version1_inspection_expectations(request):
    """Pure caller assertions, using the existing exact version1 candidate."""
    import re
    from ...canonical import profile_digest
    from .preparation import _version1_publication_candidate
    _require(type(request) is dict and set(request) == {'operation',
        'native_version1_publication_inspection_request_version','request_id',
        'target_locator','expected_current_digest','expected_digest','expected_receipt_digest'}
        and request['operation'] == 'inspect'
        and type(request['native_version1_publication_inspection_request_version']) is str
        and request['native_version1_publication_inspection_request_version'] == '1.0',
        'ntfs.fixed_native_request_required')
    candidate, _ = _version1_publication_candidate(request['request_id'],
        request['target_locator'], request['expected_current_digest'])
    def digest(value):
        return type(value) is str and re.fullmatch(r'sha256:[0-9a-f]{64}', value) is not None
    _require(digest(request['expected_receipt_digest']), 'ntfs.invalid_expected_receipt_digest')
    _require(request['expected_digest'] is None or digest(request['expected_digest']),
        'publish.invalid_expected_digest')
    capture = {'_expected_candidate_digest': profile_digest('candidate', candidate),
        '_expected_receipt_digest': request['expected_receipt_digest']}
    if request['expected_digest'] is not None:
        capture['_expected_frozen_input'] = ('payload', request['expected_digest'])
    return capture


def _inspect_with_channel_seal(application,authority,*,evidence_root,run_id,root_bindings,
        _expected_candidate_digest=None, _expected_frozen_input=None, _expected_receipt_digest=None,
        _canonical_result_context=None, _bundle_result_context=None):
    """Read invocation only; original seal and primary-error semantics apply."""
    _require(_canonical_result_context is None or _bundle_result_context is None,
        'ntfs.fixed_inspection_role_required')
    primary=None;response=None;reference=None;projection=None
    try:
        assertions=({} if _expected_candidate_digest is None and _expected_frozen_input is None else {
            '_expected_candidate_digest':_expected_candidate_digest,
            '_expected_frozen_input':_expected_frozen_input})
        if _bundle_result_context is not None:
            _require(_expected_frozen_input is None,'ntfs.fixed_inspection_role_required')
            response,reference,projection=application._inspect_bundle_with_result(
                evidence_root=evidence_root,run_id=run_id,root_bindings=root_bindings,
                _expected_candidate_digest=_expected_candidate_digest)
        elif _canonical_result_context is None:
            response=application.inspect(evidence_root=evidence_root,run_id=run_id,
                root_bindings=root_bindings,**assertions)
        else:
            response,reference=application._inspect_with_result(evidence_root=evidence_root,
                run_id=run_id,root_bindings=root_bindings,_include_canonical_result=True,**assertions)
        if _expected_receipt_digest is not None and response.payload['success'] is True:
            _require(response.payload.get('receipt_digest')==_expected_receipt_digest,
                'ntfs.bundle_publication_receipt_mismatch' if _bundle_result_context is not None
                else 'ntfs.file_publication_receipt_mismatch')
        if _canonical_result_context is not None:
            from .parent_result import validate_native_file_inspection_result
            reference=validate_native_file_inspection_result(response.payload,reference,
                run_id=run_id,**_canonical_result_context)
        if _bundle_result_context is not None:
            from .parent_result import validate_native_bundle_result_delivery
            frame={'protocol':'phase.native.command','version':'1.3','channel_id':
                _bundle_result_context['channel_id'],'run_id':run_id,'result':response.payload,
                'exit_code':response.exit_code,'canonical_result':reference,'bundle_manifest':projection}
            reference,projection=validate_native_bundle_result_delivery(frame,run_id=run_id,
                **_bundle_result_context)
    except BaseException as error:primary=error
    finally:
        try:authority.seal(intent_digest=None)
        except BaseException as error:
            if primary is None:primary=error
            else:
                try:primary.add_note('Native inspection channel seal: '+type(error).__name__)
                except BaseException:pass
    if primary is not None:raise primary
    if _bundle_result_context is not None:return response,reference,projection
    return response if _canonical_result_context is None else (response,reference)


def run_native_inspection(launch):
    """One fresh read-only invocation; all target/Original verification is shared."""
    if launch.invocation['request'].get('operation')=='recover_publication':
        from .recovery_frontdoor import run_publication_observe_core
        return run_publication_observe_core(launch)
    from ...application import PhaseApplication
    from ...command_result import validate_command_result
    from ...installation import _native_registry_for_launch,_native_installation_for_manifest
    from .parent_result import (_native_file_result_mode,_native_bundle_result_mode,
        _native_bundle_inspection_expectations,validate_native_bundle_result_delivery)
    from .exchange_deadline import linux_exchange_deadline_ns
    launch.check_runtime();_require(launch._inspection_only,'ntfs.fixed_inspection_role_required')
    cutoff=linux_exchange_deadline_ns()
    if cutoff is not None:
        _require(time.monotonic_ns()<cutoff,'ntfs.channel_deadline_expired')
    identities=_linux_stdio_identity();request=launch.invocation['request']
    bundle_result=_native_bundle_result_mode(request)
    _require(not bundle_result or launch._bundle,'ntfs.original_bundle_effect_required')
    version1_inspection=(type(request)is dict and 'native_version1_publication_inspection_request_version'in request)
    capture=(_native_bundle_inspection_expectations(request) if bundle_result else
        _native_version1_inspection_expectations(request) if version1_inspection else
        _native_file_inspection_expectations(request))
    include_result=_native_file_result_mode(request)
    reference=projection=binding=None
    registry=_native_registry_for_launch(launch)
    if capture and not bundle_result:
        from ...publish_file import CONTRACT_BINDING
        manifest=parse_json_bytes(launch._manifest_bytes,maximum_bytes=2*1024**2)
        exact='publish_new_version.v1@1.0.0'if version1_inspection else CONTRACT_BINDING
        selected=registry.contract_bindings().get(exact)
        _require(selected is not None and manifest.get('contract')==selected
            and(not version1_inspection or manifest.get('native_read_installation_version')in {'1.2','1.4'}),
            'ntfs.original_single_effect_required')
    try:
        history_bytes,history_digest=getattr(launch,'history_manifest_set',(None,None))
        registry,installation=_native_installation_for_manifest(manifest_bytes=launch._manifest_bytes,
            expected_manifest_digest=launch.installation_digest,run_id=launch.run_id,
            operation_nonce=launch.operation_nonce,channel_id=launch.channel_id,
            _inspection_only=True,history_manifest_set_bytes=history_bytes,
            history_manifest_set_digest=history_digest,
            _experimental_admission_context=getattr(launch,'_experimental_admission_context',None),
            **_owner_directory_installation_arguments(launch))
    except (PhaseError,OSError,ValueError) as error:
        response=PhaseApplication(registry=registry)._failure('inspect',error)
    else:
        manifest=launch.manifest;binding=installation.read_binding
        context=({'request':request,'manifest_bytes':launch._manifest_bytes,
            'expected_manifest_digest':launch.installation_digest,'registry':registry} if include_result else None)
        bundle_context=({'request':request,'read_binding':binding,'expected_manifest_digest':
            launch.installation_digest,'registry':registry,'channel_id':launch.channel_id}if bundle_result else None)
        inspected=_inspect_with_channel_seal(PhaseApplication(registry=registry,installation=installation),
            installation.authority,evidence_root=Path(manifest['evidence_root']),run_id=launch.run_id,
            root_bindings={k:Path(v)for k,v in manifest['root_projections'].items()},**capture,
            **({'_canonical_result_context':context}if include_result else
                {'_bundle_result_context':bundle_context}if bundle_result else {}))
        if bundle_result:response,reference,projection=inspected
        elif include_result:response,reference=inspected
        else:response=inspected
    validate_command_result(response.payload,registry);launch.check_runtime()
    frame={'protocol':'phase.native.command','version':'1.0','channel_id':launch.channel_id,
        'run_id':launch.run_id,'result':response.payload,'exit_code':response.exit_code}
    if bundle_result:
        frame.update(version='1.3',canonical_result=reference,bundle_manifest=projection)
        validate_native_bundle_result_delivery(frame,request=request,run_id=launch.run_id,
            channel_id=launch.channel_id,read_binding=binding,
            expected_manifest_digest=launch.installation_digest,registry=registry)
    elif include_result:
        frame.update(version='1.1',canonical_result=reference)
        from .parent_result import validate_native_file_result_delivery
        validate_native_file_result_delivery(frame,request=request,run_id=launch.run_id,
            channel_id=launch.channel_id,manifest_bytes=launch._manifest_bytes,
            expected_manifest_digest=launch.installation_digest,registry=registry)
    _deliver_linux_frame(frame,identities)
    return response.exit_code


def run_native_original(launch):
    from .bootstrap import _NativeAcceptedLaunch
    from .original_endpoint import native_original_query

    _require(type(launch) is _NativeAcceptedLaunch, 'ntfs.inspection_only_operation_forbidden')
    request = launch.invocation['request']
    _require(launch._inspection_only is (request.get('action') == 'publication_status'),
        'ntfs.inspection_only_operation_forbidden')
    launch.check_runtime()
    identities=_linux_stdio_identity()
    # Existing reader/parser return only after their evidence FDs are closed.
    # Delivery stdio is not evidence ownership and cannot authorize mutation.
    response=native_original_query(launch,launch.invocation['request'])
    if (launch._version1 or launch._version2) and launch.invocation['request']['action'] == 'read_executing':
        from .original_transfer import original_version1_frames,original_version2_frames
        from ...canonical import digest_bytes
        deadline=time.monotonic()+30
        frames=original_version2_frames if launch._version2 else original_version1_frames
        for raw in frames(response,channel_id=launch.channel_id,leg='reader',
                query_digest=digest_bytes(canonical_bytes(launch.invocation['request']))):
            _deliver_linux_frame(parse_json_bytes(raw),identities,_deadline=deadline)
    else:
        _deliver_linux_frame(response,identities)
    return 0


def _run_native_publication_status(launch):
    from .bootstrap import _NativeAcceptedLaunch
    from ...publication_status import PublicationStatus

    _require(type(launch) is _NativeAcceptedLaunch and launch._inspection_only is True,
        'ntfs.fixed_inspection_role_required')
    launch.check_runtime()
    value = launch._query_original('publication_status', None)
    _require(type(value) is dict and set(value) == set(PublicationStatus.model_fields),
        'ntfs.parent_command_binding_mismatch')
    status = PublicationStatus.model_validate(value)
    _require(status.run_id == launch.run_id and
        ((status.query_succeeded and status.exit_code == 0 and status.error is None)
         or (not status.query_succeeded and status.exit_code == 10 and bool(status.error))),
        'ntfs.parent_command_binding_mismatch')
    return {'protocol': 'phase.native.command', 'version': '1.0', 'channel_id': launch.channel_id,
            'run_id': launch.run_id, 'result': status.model_dump(), 'exit_code': status.exit_code}


class _ClosedStagedFileInspectionLoss(Exception):
    """The unary reader's owned Windows process and pipes were finalized."""

    code = 'publish_file.inspection_transport_closed'

    def __init__(self, launch):
        super().__init__(self.code)
        self.launch = launch


def run_native_parent(launch, *, _prepared_ack_test=None, _dynamic_a05_test=None, _g01_creation_handle_test=None,
                      _c05_transport=None, _report_closed_staged_inspection_loss=False,
                      _qualification_inspection=False):
    request = launch.invocation['request']
    if type(request) is dict and request.get('operation') == 'publication_status':
        _require(not _qualification_inspection and not _report_closed_staged_inspection_loss
            and all(hook is None for hook in (_prepared_ack_test, _dynamic_a05_test,
                _g01_creation_handle_test, _c05_transport)), 'ntfs.fixed_inspection_role_required')
        return _run_native_publication_status(launch)
    from .parent import _NativeWindowsParent,_FailFirstPreparedAck
    from .process_witness import WindowsProcessWitness
    from .input_stage import _qualification_bulk_deadline_ns
    inspection_deadline = None
    if _qualification_inspection:
        from .bootstrap import _NativeAcceptedLaunch
        from .input_stage import _active_input_deadline_ns, _left
        from .owner_directory_launch import _qualification_cold_publication_seconds
        inspection_deadline = _active_input_deadline_ns()
        _require(_qualification_inspection is True and type(launch) is _NativeAcceptedLaunch
            and launch._inspection_only is True and launch.invocation['request'] == {'operation': 'inspect'}
            and _qualification_cold_publication_seconds(launch._config) == 900
            and all(hook is None for hook in (_prepared_ack_test, _dynamic_a05_test,
                _g01_creation_handle_test, _c05_transport)), 'ntfs.fixed_inspection_role_required')
        _left(inspection_deadline)
    deadline = None
    if _report_closed_staged_inspection_loss is not False:
        from .input_stage import _active_input_deadline_ns
        deadline = _active_input_deadline_ns()
        _require(_report_closed_staged_inspection_loss is True and type(deadline) is int
            and launch._inspection_only is True and launch.invocation['request']=={'operation':'inspect'}
            and launch._config.get('native_launch_version')=='4.0'
            and all(hook is None for hook in (_prepared_ack_test,_dynamic_a05_test,
                _g01_creation_handle_test,_c05_transport)), 'ntfs.staged_file_reader_required')
    if _prepared_ack_test is not None:
        _require(type(_prepared_ack_test) is _FailFirstPreparedAck,
            'ntfs.prepared_ack_test_role_required')
        _prepared_ack_test.check_launch(launch)
    if _dynamic_a05_test is not None:
        from .dynamic_a05_test import _DynamicA05Test
        _require(_prepared_ack_test is None,'ntfs.dynamic_a05_test_role_required')
        if type(_dynamic_a05_test) is not _DynamicA05Test:
            from .staged_dynamic_a05 import _StagedDynamicA05Test
            _require(type(_dynamic_a05_test) is _StagedDynamicA05Test,'ntfs.dynamic_a05_test_role_required')
        _dynamic_a05_test.check_launch(launch)
    if _g01_creation_handle_test is not None:
        from .g01_creation_handle_test import _G01CreationHandleTest
        _require(type(_g01_creation_handle_test) is _G01CreationHandleTest
            and _prepared_ack_test is None and _dynamic_a05_test is None,
            'ntfs.g01_test_role_required')
        _g01_creation_handle_test.check_launch(launch)
    if _c05_transport is not None:
        from .c05_windows_transport import _C05WindowsTransport
        _require(type(_c05_transport) is _C05WindowsTransport and _prepared_ack_test is None
            and _dynamic_a05_test is None and _g01_creation_handle_test is None,
            'ntfs.fixed_c05_transport_required')
        _c05_transport.check_launch(launch)
    launch.check_runtime()
    if inspection_deadline is not None:
        _left(inspection_deadline)
    bulk_deadline = (_qualification_bulk_deadline_ns(launch) if all(hook is None for hook in
        (_prepared_ack_test, _dynamic_a05_test, _g01_creation_handle_test, _c05_transport)) else None)
    process=(launch.spawn_inspection() if launch._inspection_only else launch.spawn_core())
    witness=pipe=None
    response=fact=closing=None
    primary=None
    try:
        witness=WindowsProcessWitness(process)
        pipe=launch._pipe(process)
        if inspection_deadline is not None:
            from .exchange_deadline import send_linux_invocation
            pipe._bind_qualification_exchange_deadline(inspection_deadline)
            send_linux_invocation(pipe, launch._invocation_bytes, role='inspect', deadline_ns=inspection_deadline)
        elif bulk_deadline is None:
            pipe.send_frame(launch._invocation_bytes,_cap_input_deadline(time.perf_counter_ns()+30_000_000_000))
        else:
            from .exchange_deadline import send_linux_invocation
            send_linux_invocation(pipe, launch._invocation_bytes, role='core', deadline_ns=bulk_deadline)
            pipe._bind_qualification_exchange_deadline(bulk_deadline)
        if _g01_creation_handle_test is not None:
            owner=_NativeWindowsParent(launch,pipe,_g01_creation_handle_test=_g01_creation_handle_test)
        elif _dynamic_a05_test is not None:
            owner=_NativeWindowsParent(launch,pipe,_dynamic_a05_test=_dynamic_a05_test)
        else:
            owner=(_NativeWindowsParent(launch,pipe) if _prepared_ack_test is None else
                _NativeWindowsParent(launch,pipe,_prepared_ack_test=_prepared_ack_test))
        if inspection_deadline is not None:
            response=owner.serve(_inspection_deadline_ns=inspection_deadline)
        elif bulk_deadline is not None:
            response=owner.serve(_bulk_core_deadline_ns=bulk_deadline)
        else:
            response=owner.serve()
    except BaseException as error:primary=error
    finally:
        try:
            _require(witness is not None,'ntfs.core_creation_witness_unavailable')
            fact=witness.wait_for_exit(_input_observation_timeout_ms(60000))
            _require(fact['worker_exit_established'] is True,'ntfs.core_delivery_process_exit_unknown')
            closing=launch._finalize_exited(process,pipe)
        except BaseException as error:
            if primary is None:primary=error
            else:
                try:primary.add_note('Native Core delivery finalization: '+type(error).__name__)
                except BaseException:pass
    if primary is not None:
        cause = primary.__cause__
        # A broken, closing or disconnected Win32 pipe may report an error
        # instead of an empty read. Other transport errors remain unresolved.
        if (deadline is not None and closing is not None and time.perf_counter_ns()<deadline
                and type(primary) is PhaseError and primary.code=='ntfs.pipe_frame_unknown'
                and primary.details.get('direction')=='receive'
                and ((type(cause) is PhaseError and cause.code=='ntfs.pipe_eof')
                     or (isinstance(cause,OSError) and getattr(cause,'winerror',None) in (109,232,233)))
                and witness.process is process and witness._handle_object is process._handle
                and process._handle.closed is True
                and all(stream.closed is True for stream in (process.stdin,process.stdout,process.stderr))
                and fact['pid']==closing['pid']==process.pid
                and fact['creation_filetime']==closing['creation_filetime']==witness.creation_filetime
                and fact['wait_result']==closing['wait_result']==0
                and fact['exit_code']==closing['exit_code']==process.returncode
                and time.perf_counter_ns()<deadline):
            raise _ClosedStagedFileInspectionLoss(launch) from primary
        raise primary
    _require(response is not None and fact['exit_code']==response['exit_code'],
        'ntfs.core_command_delivery_unconfirmed')
    # This HANDLE belongs to Docker CLI, NOT Linux exec. No Linux-process exit
    # or original closure proof is derived from it; server ingress is consumed.
    if _c05_transport is not None:
        _c05_transport.observe(launch,process,witness,fact,closing,response)
    if bulk_deadline is not None:
        _require(time.perf_counter_ns() < bulk_deadline, 'input_stage.deadline')
    if inspection_deadline is not None:
        _left(inspection_deadline)
    return response

def _run_version1_worker_transfer(launch,original,pipe,deadline,*,_version2=False):
    from .windows_pipe import WindowsPipeFrames
    from .original_transfer import _Version1OriginalDecoder,_Version2OriginalDecoder
    from .worker import run_version1_worker,run_version2_worker
    _require(type(_version2) is bool and _version2==launch._version2,'ntfs.original_closed_role_required')
    _require(type(pipe) is WindowsPipeFrames and type(deadline) is int,
        'ntfs.version1_owned_deadline_required')
    primary=None
    try:
        decoder_type=_Version2OriginalDecoder if _version2 else _Version1OriginalDecoder
        decoder=decoder_type(channel_id=launch.channel_id,leg='worker',query_digest=None,
            expected_context={'run_id':launch.run_id,'operation_nonce':launch.operation_nonce,
                'installation_digest':launch.installation_digest},
            **({'expected_grants':canonical_bytes(launch.root_grants)} if _version2 else
                {'expected_grant':canonical_bytes(launch.root_grant)}))
        decoder.feed(canonical_bytes(original))
        while not decoder.ended:
            raw,_=pipe.receive_frame(deadline)
            decoder.feed(raw)
        parsed=decoder.finish()
        launch.check_runtime()
        # Worker pipe remains open for READY/GO; no reader EOF is invented.
        run_worker=run_version2_worker if _version2 else run_version1_worker
        run_worker(pipe,parse_json_bytes(parsed.context_bytes),parse_json_bytes(parsed.grant_bytes),
            parse_json_bytes(parsed.effect_bytes),parsed.content_bytes,parsed.timestamp,
            _handshake_deadline_ns=deadline)
        launch.check_runtime()
    except BaseException as error:primary=error
    _close_worker_stdio(primary)
    return 0


def _bind_worker_qualification_exchange(launch,pipe,deadline):
    """Lend the Original's cutoff to this Worker transport after role validation."""
    from .bootstrap import _NativeAcceptedLaunch
    from .owner_directory_launch import _qualification_cold_publication_seconds
    from .windows_pipe import WindowsPipeFrames
    _require(type(launch) is _NativeAcceptedLaunch and type(pipe) is WindowsPipeFrames
        and _qualification_cold_publication_seconds(launch._config)==900,
        'ntfs.qualification_worker_exchange_scope')
    pipe._bind_qualification_exchange_deadline(deadline)


def _run_file2_worker_transfer(launch,original,pipe,deadline,*,_qualification_exchange_deadline=False):
    """Metadata initial frame; fixed worker verifies first-pass bytes before native I/O."""
    from .file2_execution import _file2_projection_from_value,run_file2_worker
    from .file2_stream import _file2_binary_chunks_for_contract
    maximum=(900 if _qualification_exchange_deadline else 30)*1_000_000_000
    _require(type(deadline) is int and 0<deadline-time.perf_counter_ns()<=maximum,
        'ntfs.file2_owned_deadline_required')
    _require(type(original) is dict and set(original)=={'native_worker_original_version','channel_id','projection'}
        and original['native_worker_original_version']=='2.0'
        and original['channel_id']==launch.channel_id,'ntfs.worker_original_binding_mismatch')
    parsed=_file2_projection_from_value(original['projection'])
    context=parse_json_bytes(parsed.context_bytes)
    _require(context['run_id']==launch.run_id and context['operation_nonce']==launch.operation_nonce
        and context['installation_digest']==launch.installation_digest
        and parse_json_bytes(parsed.grant_bytes)==launch.root_grant,'ntfs.worker_original_binding_mismatch')
    primary=None
    try:
        launch.check_runtime()
        if _qualification_exchange_deadline:
            _bind_worker_qualification_exchange(launch,pipe,deadline)
        run_file2_worker(pipe,parsed,launch.channel_id,_transfer_deadline_ns=deadline,
            _binary_chunks=_file2_binary_chunks_for_contract(launch.manifest['contract']))
        launch.check_runtime()
    except BaseException as error:primary=error
    _close_worker_stdio(primary)
    return 0


def _run_bundle_worker_transfer(launch,original,pipe,deadline,*,_qualification_exchange_deadline=False):
    """Metadata initial frame; fixed worker verifies first-pass bytes before native I/O."""
    from .bundle_execution import _bundle_projection_from_value,run_bundle_worker
    from .bundle_stream import _bundle_binary_chunks_for_original
    from .bootstrap import _is_bundle_recovery_launch
    from .bundle_execution import historical_bundle
    historical_bundle(launch.manifest, replay=False)
    recovery_launch=_is_bundle_recovery_launch(launch)
    if recovery_launch and type(original) is dict and original.get('native_worker_original_version')=='4.0':
        _require(not _qualification_exchange_deadline,'ntfs.qualification_worker_exchange_scope')
        from .bundle_recovery_worker import run_recovery_worker
        primary=None
        try:run_recovery_worker(launch,original,pipe,deadline)
        except BaseException as error:primary=error
        _close_worker_stdio(primary)
        return 0
    maximum=(900 if _qualification_exchange_deadline else 30)*1_000_000_000
    _require(type(deadline) is int and 0<deadline-time.perf_counter_ns()<=maximum,
        'ntfs.bundle_owned_deadline_required')
    _require(type(original) is dict and set(original)=={'native_worker_original_version','channel_id','projection'}
        and original['native_worker_original_version']=='3.0'
        and original['channel_id']==launch.channel_id,'ntfs.worker_original_binding_mismatch')
    parsed=_bundle_projection_from_value(original['projection'])
    context=parse_json_bytes(parsed.context_bytes)
    _require(context['run_id']==launch.run_id and context['operation_nonce']==launch.operation_nonce
        and context['installation_digest']==launch.installation_digest
        and parse_json_bytes(parsed.grant_bytes)==launch.root_grant,'ntfs.worker_original_binding_mismatch')
    primary=None
    try:
        launch.check_runtime()
        binary_chunks=_bundle_binary_chunks_for_original(launch.manifest,parsed.contract_bytes)
        if _qualification_exchange_deadline:
            _bind_worker_qualification_exchange(launch,pipe,deadline)
        if recovery_launch:
            from .bundle_recovery_capture import run_bundle_worker_capture
            run_bundle_worker_capture(pipe,parsed,launch.channel_id,_transfer_deadline_ns=deadline,
                _binary_chunks=binary_chunks)
        else:
            run_bundle_worker(pipe,parsed,launch.channel_id,_transfer_deadline_ns=deadline,
                _binary_chunks=binary_chunks)
        launch.check_runtime()
    except BaseException as error:primary=error
    _close_worker_stdio(primary)
    return 0
