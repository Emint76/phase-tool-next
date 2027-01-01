"""Offline only: no Worker, MCP process, or qualification installation."""
from pathlib import Path
import hashlib
import pytest


def test_fixed_launcher():
    from tests.fixtures.native.g01_v2_launcher import render
    from phase_tool.mutation.ntfs import g01_v2 as v
    raw = render()
    compile(raw, 'launcher.py', 'exec')
    assert 'sha256:' + hashlib.sha256(raw).hexdigest() == v.LAUNCHER
    assert b'run_g01_v2_mcp(' in raw
    assert b'run_native_prepared_mcp(' not in raw

from unittest.mock import patch
from phase_tool.canonical import canonical_bytes as enc, canonical_digest as digest, digest_bytes
from phase_tool.errors import PhaseError
from phase_tool.mutation.ntfs import g01_creation_handle_test as g, g01_v2 as v
from phase_tool.mutation.ntfs.bootstrap import _NativeAcceptedLaunch as Launch
from tests.test_native_owner_directory_fixture import fixture, rows
import os
import time


def setup_case(v=v):
    doc = fixture()
    row = rows(enc(doc).replace(doc['fixture_uuid'].encode(), v.FIXTURE.encode()))[0]
    launch = object.__new__(Launch)
    launch._experimental_admission_context = row.experimental_admission
    launch._inspection_only = False
    launch._manifest_bytes = row.manifest_bytes
    launch._manifest_digest = row.manifest_digest
    launch._invocation_bytes = enc(dict(run_id=v.RUN, request=v.request(doc['preparation_root']),
                                        channel_id='a'*32, operation_nonce='b'*32))
    start = time.perf_counter_ns() - 1000000
    binding = dict(g01_creation_handle_test_version='2.0', campaign=v.CAMPAIGN, cut=v.CUT,
                   fixture_uuid=v.FIXTURE, role='File1', repeat=0, nonce='e'*64, run_id=v.RUN,
                   installation_id=launch.manifest['installation_id'], contract=launch.manifest['contract'],
                   root_grants_digest=digest(launch.root_grants), evidence_identity_digest=digest(doc['evidence_identity']),
                   preparation_identity_digest=digest(doc['preparation_identity']),
                   request_digest=digest(launch.invocation['request']), rpc_id=v.RPC, tool=v.TOOL,
                   case_started_ns=start, case_deadline_ns=start+(900 if v.RPC == 'g01v3-file1-00' else 30)*10**9,
                   harness=dict(pid=os.getpid()+10, creation_filetime=999, image_path=str(Path(__file__).absolute()),
                                image_sha256='sha256:'+'1'*64))
    return launch, binding


def token_for(launch, binding, rpc=v.RPC, drift=False, launcher=None, base=None):
    from tests.fixtures.native.g01_v2_launcher import render
    base = base or Path(__file__).absolute().parent
    pins = {str(base/'g01-creation-handle-test.json'):digest(binding)}
    launcher = render() if launcher is None else launcher
    graph = dict(launcher_digest=digest_bytes(launcher), windows=dict(dependency_file_digests={} if drift else pins))
    manifest = launch.manifest
    manifest['composition']['artifact_graph_digest'] = digest(graph)
    launch._manifest_bytes = enc(manifest)
    launch._manifest_digest = digest(manifest)
    launch._config_bytes = enc(dict(windows_launcher=str(base/'launcher.py'), artifact_graph=graph,
                                    dependency_file_digests=pins, reader_container_id='c'*64, native_launch_version='2.0'))
    with patch.object(Launch,'check_runtime'), patch.object(g,'_fixed_read',side_effect=[launcher,enc(binding)]):
        seconds = 900 if rpc == 'g01v3-file1-00' else 30
        return g._G01CreationHandleTest(launch, _initial_deadline_ns=time.perf_counter_ns()+seconds*10**9,
                                        _mcp_rpc=rpc)


def test_exact_case():
    launch, binding = setup_case()
    assert token_for(launch,binding)._binding == binding
    for k in binding:
        bad = dict(binding)
        bad[k] = (1 if k=='repeat' else 0 if k.startswith('case_') else {} if k=='harness' else 'foreign')
        with pytest.raises(PhaseError):
            token_for(launch,bad)
    for options in [dict(drift=True),dict(rpc='other'),dict(rpc=None)]:
        with pytest.raises(PhaseError):
            token_for(launch,binding,**options)


@pytest.mark.parametrize('version', [2, 3])
def test_sdk_entry_one_shot(version, tmp_path, monkeypatch):
    from phase_tool.mutation.ntfs import g01_v2_mcp as server, inspection_mcp as m, input_stage
    from types import SimpleNamespace
    from phase_tool.mutation.ntfs import g01_v2 as v
    if version == 3:
        from phase_tool.mutation.ntfs import g01_v3 as v, g01_v3_mcp as server
        from tests.test_native_g01_v3 import prepare
        launch, binding = setup_case(v)
        _, work, snapshot = prepare(tmp_path, monkeypatch, launch, binding)
        launcher = snapshot['launcher.py']
        (work/'g01-v2-request.json').write_bytes(enc(v.frame(launch.invocation['request'])))
    else:
        launch, binding = setup_case()
        token_for(launch,binding)
        launcher = server_launcher()
    sdk = server._server(config_bytes=launch._config_bytes, expected_config_digest=digest_bytes(launch._config_bytes),
                         manifest_bytes=launch._manifest_bytes, expected_manifest_digest=launch.installation_digest,
                         _experimental_admission_context=launch._experimental_admission_context)
    tool, = sdk._tool_manager.list_tools()
    assert tool.name == 'phase_execute_prepared'
    assert tool.parameters['additionalProperties'] is False
    assert set(tool.parameters['properties']) == {'run_id','candidate_path','input_paths','expected_inputs','maximum_candidate_bytes'}
    args = launch.invocation['request']; del args['operation']
    def check_budget(actual, *, _g01_creation_handle_test):
        assert actual is launch
        cutoff = binding['case_deadline_ns']
        assert input_stage._active_input_deadline_ns() == _g01_creation_handle_test.deadline_ns == cutoff
        assert cutoff - binding['case_started_ns'] == (900 if version == 3 else 30)*10**9
        with patch.object(input_stage.time, 'perf_counter_ns', return_value=cutoff-1) as now:
            assert input_stage._cap_input_deadline(cutoff+1) == cutoff
            now.return_value = cutoff
            with pytest.raises(PhaseError, match='input_stage.deadline'):
                input_stage._cap_input_deadline(cutoff+1)
        raise RuntimeError('stop-before-core')

    with patch.object(m,'_NativeAcceptedLaunch',return_value=launch) as factory, patch.object(Launch,'check_runtime'), \
         patch.object(g,'_fixed_read',side_effect=[launcher,enc(binding),enc(v.frame(launch.invocation['request']))]), \
         patch.object(g,'_write_raw') as claim, \
         patch.object(input_stage,'os',SimpleNamespace(name='nt',getpid=os.getpid)), \
         patch.object(m,'run_native_parent',side_effect=check_budget) as parent:
        import asyncio
        from mcp.server.fastmcp.exceptions import ToolError
        def invoke(**kwargs):
            return asyncio.run(tool.run(dict(args,run_id=v.RUN,**kwargs),context=SimpleNamespace(request_id=v.RPC)))
        with pytest.raises(ToolError,match='extra_forbidden'):
            invoke(work='other')
        with pytest.raises(ToolError,match='extra_forbidden'):
            invoke(cut='other')
        factory.assert_not_called()
        with pytest.raises(ToolError,match='stop-before-core'):
            invoke()
        assert parent.call_args.kwargs['_g01_creation_handle_test']._binding == binding
        with pytest.raises(PhaseError):
            tool.fn(ctx=SimpleNamespace(request_id=v.RPC),run_id=v.RUN,**args)
        assert factory.call_count == parent.call_count == claim.call_count == 1
        assert claim.call_args.args[0].name=='g01-v2-dispatch.json'
        assert claim.call_args.args[1]['invocation']==launch.invocation


def server_launcher():
    from tests.fixtures.native.g01_v2_launcher import render
    return render()


def worker_data(launch, v=v):
    from types import SimpleNamespace
    ctx = dict(worker_protocol='phase.native.file-worker', worker_version='1.0', run_id=v.RUN,
               operation_nonce=launch.operation_nonce, installation_digest=launch.installation_digest,
               intent_digest=digest('intent'), native_binding_digest=digest('binding'),
               effect_plan_digest=digest('plan'), implementation_artifact_digest=digest('impl'))
    effect = dict(kind='exclusive_create', target={'relative_locator':'g01-v2.txt'},
                  content_digest=digest_bytes(b'X'), content_length=1)
    parsed = SimpleNamespace(context_bytes=enc(ctx), effect_bytes=enc(effect), content_bytes=b'X',
                             grant_bytes=enc(launch.root_grant))
    ready = dict(worker_ready_version='1.0', context=ctx, pid=42, grant_digest=digest(launch.root_grant),
                 effect_digest=digest(effect), content_digest=digest_bytes(b'X'), content_length=1)
    return parsed, ready


@pytest.mark.parametrize('mode', ['ordinary','v1','v2','invalid-ready','cut-failure'])
def test_real_parent_cut_order(mode):
    from phase_tool.mutation.ntfs import parent as p
    from unittest.mock import Mock
    launch, binding = setup_case()
    token = token_for(launch,binding)
    if mode=='v1': token._mcp_rpc=None
    parsed, ready = worker_data(launch)
    if mode=='invalid-ready': ready['pid'] += 1
    owner = object.__new__(p._NativeWindowsParent)
    owner._launch=launch; owner._consumed=True
    owner._g01_creation_handle_test=None if mode=='ordinary' else token
    owner._inspection_only=owner._spawn_attempted=owner._go_attempted=owner._worker_finalized=False
    owner._version1=owner._version2=owner._file2=owner._bundle=False
    owner._ready_wire=owner._completion_wire=None
    events=[]
    launch.read_original=Mock(return_value=parsed)
    launch.spawn_worker=Mock(return_value=Mock(pid=42))
    launch.send_worker_original=lambda *_: events.append('original')
    pipe=Mock(); launch.worker_pipe=Mock(return_value=pipe)
    pipe.receive_frame.side_effect=[(enc(ready),None),OSError('no completion')]
    pipe.send_frame.side_effect=lambda *_: events.append('go')
    def cut(*args,**kwargs):
        events.append('ready' if kwargs.get('_ready_wire')==enc(ready) else 'job')
        if mode in ('v1','cut-failure'): raise OSError('hold')
    with patch.object(p,'WindowsProcessWitness') as witness, patch.object(g._G01CreationHandleTest,'worker_job_bound',side_effect=cut):
        witness.return_value.wait_for_exit.return_value={'worker_exit_established':False}
        with pytest.raises(PhaseError,match='parent_execution_unresolved'):
            owner._execute(digest('intent'))
    assert events=={'ordinary':['original','go'],'v1':['job'],'v2':['original','ready','go'],
                    'invalid-ready':['original'],'cut-failure':['original','ready']}[mode]


@pytest.mark.parametrize('fault', ['ok','timeout','wrong-worker','close-error','arm-drift','late','bad-release',
                                   'reader-drift','server-exited','server-unknown'])
@pytest.mark.parametrize('version', [2, 3])
def test_joined_handle_exchange(fault, version, tmp_path, monkeypatch):
    from phase_tool.mutation.ntfs import g01_v2 as v
    if version == 3:
        from phase_tool.mutation.ntfs import g01_v3 as v
        from tests.test_native_g01_v3 import prepare, record_reader
    import io
    import subprocess
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from unittest.mock import Mock
    from tests import native_g01_v2_receiver as r
    from phase_tool.mutation.ntfs.worker_job import WindowsWorkerJob
    from phase_tool.canonical import parse_json_bytes
    launch, binding = setup_case(v)
    binding['harness']['image_sha256']=digest_bytes(b'image')
    if version == 3:
        token, work, snapshot = prepare(tmp_path, monkeypatch, launch, binding)
    else:
        token = token_for(launch,binding)
    parsed, ready = worker_data(launch, v)
    launch._worker = Mock(pid=42)
    launch._worker_job = object.__new__(WindowsWorkerJob)
    if version == 2:
        token._original_reader_intent = digest('intent')
    parent = Path(launch._config['windows_launcher']).parent
    server = object.__new__(subprocess.Popen)
    server._child_created = False
    server.pid = os.getpid(); server._handle = 80
    server.args = ['python','-I','-S','-B','-u',str(parent/'launcher.py'),'execute-mcp']
    server.stdin,server.stdout = io.BytesIO(),io.BytesIO()
    if fault=='close-error': server.stdout.close=Mock(side_effect=OSError('close'))
    final_server_wait = {'ok':258,'server-exited':0,'server-unknown':0xffffffff}
    server_wait_result = 258
    exit_trace = []
    files = {}; events={k:threading.Event() for k in ('offer','ack','abort','armed','release')}
    sent = threading.Event()
    server.stdin.flush = sent.set
    real_write, real_read = g._write_raw, g._fixed_read
    def write(path,value):
        if version == 3:
            assert path.parent == work
        assert path.name not in files
        value = dict(value)
        if fault=='arm-drift' and path.name=='g01-parent-armed.json': value['offer_digest']=digest('other')
        if fault=='bad-release' and path.name=='g01-v2-disconnect.json': value['rpc_id']='other'
        if version == 3:
            real_write(path, value)
        files[path.name]=enc(value)
    def read(path):
        if version == 3:
            return real_read(path)
        return server_launcher() if path.name=='launcher.py' else files[path.name]
    class Kernel:
        def __init__(self): self.events=[]; self.handles=[]
        def retain(self,h): self.handles.append(h);return h
        def image(self,h): return Path(__file__).absolute()
        def identity(self,h):
            if h==80: return dict(pid=server.pid,creation_filetime=3)
            if h==90: return dict(pid=43 if fault=='wrong-worker' else 42,creation_filetime=55)
            return dict(pid=binding['harness']['pid'],creation_filetime=999)
        def call(self,api,*args,**kw):
            nonlocal server_wait_result
            if api=='OpenProcess': return 70
            if api=='GetCurrentProcess': return -1
            if api=='OpenEventW': return list(events).index(args[-1].split('-')[-1])+1
            if api=='DuplicateHandle': args[3]._obj.value=90;return 1
            if api=='SetEvent': list(events.values())[args[0]-1].set();return 1
            if api=='WaitForMultipleObjects':
                for _ in range(500):
                    if events['abort'].is_set(): return 0
                    if list(events.values())[args[1][1]-1].wait(.002): return 1
                return 258
            if api=='WaitForSingleObject':
                if args[0]==90:
                    if fault=='late' and server.stdin.closed: return 0
                    if args[1] and fault in final_server_wait:
                        assert events['release'].is_set()
                        server_wait_result = final_server_wait[fault]
                        exit_trace.append(('worker-exit',0))
                    return 258 if not args[1] or fault=='timeout' else 0
                if args[0]==80:
                    assert args[1]==0
                    if server.stdin.closed and server.stdout.closed:
                        exit_trace.append(('server',server_wait_result))
                    return server_wait_result
                if args[0]>=70: return 258
                return 0 if list(events.values())[args[0]-1].wait(min(1,args[1]/1000)) else 258
            raise AssertionError(api)
        def close_local(self): pass
    witness=Mock(pid=42,handle=89)
    witness.wait_for_exit.return_value=dict(wait_result=258,worker_exit_established=False,pid=42,creation_filetime=55)
    with patch.object(g,'_G01Kernel',Kernel), \
         patch.object(WindowsWorkerJob,'check_bound'), patch.object(Launch,'check_runtime'), \
         patch.object(g,'_artifact_read',return_value=b'image'), patch.object(g,'_fixed_read',side_effect=read), \
         patch.object(g,'_write_raw',side_effect=write), patch.object(r,'_events',return_value={k:i+1 for i,k in enumerate(events)}), \
         patch.object(r,'_self_identity',return_value=dict(pid=binding['harness']['pid'],creation_filetime=999)), \
         patch.object(r,'_exit_code',return_value=9), ThreadPoolExecutor(1) as pool:
        if version == 2:
            files['g01-creation-handle-test.json']=enc(binding)
            files['g01-v2-dispatch.json']=enc(v.dispatch(launch.invocation,digest(binding),launch.installation_digest,server.pid))
            files['g01-before-original-query-close.json']=enc(dict(
                campaign=v.CAMPAIGN,role='File1',fixture_uuid=v.FIXTURE,run_id=v.RUN,nonce=binding['nonce'],
                installation_digest=launch.installation_digest,creation_handle_closed=True,all_streams_closed=True,
                request=dict(intent_digest=digest('intent'),operation_nonce='wrong' if fault=='reader-drift' else launch.operation_nonce)))
            observation=r.Receiver()
        else:
            observation=r.ReceiverV3()
        args=(server,parent,digest(binding),launch.installation_digest,launch.invocation['request'])
        if version == 3:
            if fault == 'ok':
                stale = dict(binding, case_deadline_ns=binding['case_started_ns'] + 30_000_000_000)
                with patch.object(r, '_read', return_value=stale), pytest.raises(PhaseError, match='g01_v3_clock'):
                    r.ReceiverV3().observe(server, parent, digest(stale), *args[3:])
                assert not list(work.iterdir()) and not server.stdin.getvalue()
            work.rename(tmp_path / 'old')
            work.mkdir()
            with pytest.raises(PhaseError, match='work_binding'):
                r.ReceiverV3().observe(*args)
            with pytest.raises(PhaseError, match='work_binding'):
                token.claim_mcp_dispatch()
            assert not list(work.iterdir()) and not server.stdin.getvalue()
            work.rename(tmp_path / 'foreign')
            (tmp_path / 'old').rename(work)
        result=pool.submit(observation.observe,*args)
        if version == 3:
            if not sent.wait(2):
                result.result()
                pytest.fail('no request')
            token.claim_mcp_dispatch()
            with pytest.raises(PhaseError, match='g01_v3_reuse'):
                r.ReceiverV3().observe(*args)
            with pytest.raises(PhaseError, match='g01_v3_reuse'):
                token.claim_mcp_dispatch()
            record_reader(token, launch, fault)
        def send():
            with patch.object(g,'WindowsProcessWitness',return_value=witness):
                token.worker_job_bound(launch,launch._worker,parsed,_ready_wire=enc(ready))
        if fault in final_server_wait or fault=='timeout': send()
        else:
            with pytest.raises(PhaseError): send()
        with pytest.raises(PhaseError): send()
        if fault not in final_server_wait:
            with pytest.raises((PhaseError,OSError)): result.result()
            assert 'g01-v2-exit.json' not in files
        else:
            fact=result.result()
            exit_fact=parse_json_bytes(files['g01-v2-exit.json'])
            assert exit_fact==fact
            offer = parse_json_bytes(files['g01-worker-offer.json'])
            assert offer['original_deadline_ns'] == binding['case_deadline_ns']
            assert 0 < offer['cut_wait_deadline_ns'] - offer['captured_ns'] <= 5_000_000_000
            if version == 3:
                assert {x.name: x.read_bytes() for x in work.iterdir()} == files
                assert set(files) == {'g01-v2-request.json', 'g01-v2-dispatch.json',
                    'g01-before-original-query-close.json', 'g01-worker-offer.json',
                    'g01-receiver-ack.json', 'g01-parent-armed.json',
                    'g01-v2-disconnect.json', 'g01-v2-exit.json'}
                assert {x.name: x.read_bytes() for x in parent.iterdir()} == snapshot
            assert exit_fact['exit_code']==9 and exit_fact['worker']['handle']==90
            assert exit_fact['worker_exit_established'] is True
            assert server.stdin.closed and server.stdout.closed
            assert exit_trace==[('server',258),('worker-exit',0),('server',final_server_wait[fault])]
            assert exit_fact['server_wait_result']==final_server_wait[fault]
            assert exit_fact['classification']==('client-transport-only' if fault=='ok' else None)
        assert token._transfer.may_send_GO == (fault in final_server_wait or fault=='timeout')
        with pytest.raises(PhaseError): observation.observe(*args)


def test_rendered_sdk_gate(tmp_path):
    # Reach the first native extension lookup, never import one.
    import importlib.machinery as machinery
    from types import SimpleNamespace
    launcher = tmp_path/'launcher.py'
    raw = server_launcher()
    launcher.write_bytes(raw)
    scope = tmp_path/'g01-creation-handle-test.json'
    scope.write_bytes(b'{}')
    sdk = tmp_path/'sdk'; sdk.mkdir()
    manifest = enc(dict(root=str(sdk),platform='win_amd64',python_version='3.12.10',
                        versions={'pywin32':'312'},files={}))
    (tmp_path/'WINDOWS_SDK_MANIFEST_v1.json').write_bytes(manifest)
    roots = [str(sdk),str(sdk/'win32'),str(sdk/'win32/lib')]
    ns = dict(__file__=str(launcher),__name__='component')
    exec(compile(raw,str(launcher),'exec'),ns)
    ns['sys']=SimpleNamespace(version_info=(3,12,10),path=roots,modules={},meta_path=[
        machinery.BuiltinImporter,machinery.FrozenImporter,machinery.PathFinder])
    ns['os']=SimpleNamespace(name='nt')
    def boot(pins):
        config = enc(dict(windows_launcher=str(launcher),dependency_file_digests=pins,
                          artifact_graph=dict(launcher_digest=digest_bytes(raw),
                                              windows=dict(runtime_manifest_digest=digest_bytes(manifest)))))
        ns['fixed_windows_mcp_sdk_bootstrap'](dict(native_fixed_startup_version='2.0',
            config_digest=digest_bytes(config),dependency_roots=roots),config)
    pins={str(scope):digest_bytes(b'{}')}
    with pytest.raises(FileNotFoundError) as err: boot(pins)
    assert '_win32sysloader.pyd' in str(err.value)
    for bad in [{},{**pins,'extra':digest(1)},{str(scope):digest(1)}]:
        with pytest.raises(RuntimeError): boot(bad)


def test_v1_real_fixed_binding_unchanged():
    import uuid
    from tests.fixtures.native import g01_v2_launcher as generator
    launch,binding=setup_case()
    case=str(uuid.uuid5(uuid.UUID(g._CAMPAIGN),'File1:0'))
    run=f'od2-{case}-g01-file1-00'
    doc=fixture()
    row=rows(enc(doc).replace(doc['fixture_uuid'].encode(),case.encode()))[0]
    launch._experimental_admission_context=row.experimental_admission
    launch._manifest_bytes=row.manifest_bytes
    launch._invocation_bytes=enc(dict(launch.invocation,run_id=run))
    for key in ('rpc_id','request_digest','tool'): del binding[key]
    binding.update(g01_creation_handle_test_version='1.0',campaign=g._CAMPAIGN,cut=g._CUT,
                   fixture_uuid=case,run_id=run,installation_id=launch.manifest['installation_id'],
                   root_grants_digest=digest(launch.root_grants))
    raw=Path(generator.__file__).with_name('qualification_fixed_native_g01_launcher_v1.py.in').read_bytes()
    assert token_for(launch,binding,rpc=None,launcher=raw)._binding==binding
    with pytest.raises(PhaseError,match='fixed_launcher_required'):
        token_for(launch,binding,rpc=None)


@pytest.mark.parametrize('version', [2, 3])
def test_rendered_dispatch_and_fresh_inspection(version):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from phase_tool.mutation.ntfs import inspection_mcp, g01_v2_mcp
    if version == 3:
        from phase_tool.mutation.ntfs import g01_v3, g01_v3_mcp as server
        from tests.fixtures.native.g01_v3_launcher import render
        launch, _ = setup_case(g01_v3)
        raw = render()
        assert digest_bytes(raw) == g01_v3.LAUNCHER
    else:
        server = g01_v2_mcp
        launch, _ = setup_case()
        raw = server_launcher()
    ns = dict(__name__='component')
    exec(compile(raw,'launcher.py','exec'),ns)
    outer = dict(native_fixed_startup_version='2.0',config_digest='config',manifest_digest='manifest')
    ns.update(os=SimpleNamespace(name='nt'), fixed_windows_mcp_sdk_bootstrap=Mock(),
              fixed_startup=lambda:(outer,b'config',b'manifest',Launch,launch._experimental_admission_context))
    with patch.object(server,f'run_g01_v{version}_mcp',return_value=11) as execute, \
         patch.object(inspection_mcp,'run_native_inspection_mcp',return_value=12) as inspect:
        for role, result in [('execute-mcp',11), ('inspect-mcp',12)]:
            ns['sys']=SimpleNamespace(argv=['launcher.py',role])
            assert ns['main']()==result
        assert execute.call_count==inspect.call_count==1 and execute.call_args==inspect.call_args
        for role in ['parent','input-mcp','publish-input']:
            ns['sys']=SimpleNamespace(argv=['launcher.py',role])
            with pytest.raises(RuntimeError): ns['main']()

def test_exclusive_dispatch_replay_and_original_preservation(tmp_path):
    launch,binding=setup_case()
    token=token_for(launch,binding)
    config=launch._config
    config['windows_launcher']=str(tmp_path/'launcher.py')
    launch._config_bytes=enc(config)
    original=tmp_path/'original-canary'
    original.write_bytes(b'untouched')
    request=tmp_path/'g01-v2-request.json'
    request.write_bytes(enc(dict(v.frame(launch.invocation['request']),id='other')))
    with pytest.raises(PhaseError,match='client_frame'): token.claim_mcp_dispatch()
    claim=tmp_path/'g01-v2-dispatch.json'
    assert not claim.exists()
    request.write_bytes(enc(v.frame(launch.invocation['request'])))
    token.claim_mcp_dispatch()
    expected=enc(v.dispatch(launch.invocation,digest(binding),launch.installation_digest,os.getpid()))
    assert claim.read_bytes()==expected
    with pytest.raises(FileExistsError): token.claim_mcp_dispatch()
    assert claim.read_bytes()==expected and original.read_bytes()==b'untouched'
