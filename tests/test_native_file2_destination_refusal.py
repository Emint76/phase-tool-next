"""File2 refusal components with modeled Windows read-only handles; no native launch."""

import os
import sys
import threading
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from phase_tool.canonical import canonical_bytes, digest_bytes, parse_json_bytes
from phase_tool.errors import PhaseError
from phase_tool.mutation.ntfs import file2_execution, native, parent, proof, scoped


RUN = 'file2-destination-refusal'
LOCATOR = 'result.bin'
CHANNEL = '2' * 32
IDENTITY = native.NativeIdentity(7, 'b' * 32)
GRANT = scoped.NativeRootGrant('phase_result_root', r'\Device\HarddiskVolume7',
    '\\\\?\\volume{11111111-1111-1111-1111-111111111111}\\', 1, ('target',), IDENTITY)


@pytest.fixture
def model(monkeypatch):
    handle = object()
    facts = {'length': 10, 'links': 2}
    io = Mock(spec=native.NativeIO, _handles=[])

    @contextmanager
    def leaf(*args, **kwargs):
        yield handle

    io.child.side_effect = leaf
    io.assert_object.side_effect = lambda *args, **kwargs: dict(facts)
    io.identity.return_value = IDENTITY
    io.hash_file.return_value = digest_bytes(b'0123456789'), 10
    scope = SimpleNamespace(io=io, parent=object(), name=LOCATOR, _missing_ancestors=(),
        assert_bound=Mock(), assert_file_name=Mock())

    @contextmanager
    def scope_context(actual_io, grant, locator):
        assert actual_io is io and grant.as_dict() == owner._launch.root_grant and locator == LOCATOR
        yield scope

    monkeypatch.setattr(native, 'NativeIO', lambda: io)
    monkeypatch.setattr(scoped, 'NativeScopedTarget', scope_context)
    owner = object.__new__(parent._NativeWindowsParent)
    owner._owner = os.getpid(), threading.get_ident()
    owner._failed = owner._finished = owner._no_dispatch_finished = owner._consumed = False
    owner._bundle = owner._version2 = owner._version1 = owner._inspection_only = False
    owner._file2 = True
    owner._channel_version = '1.3'
    owner._sequence = owner._worker_count = 0
    owner._spawn_attempted = owner._go_attempted = False
    owner._worker = None
    owner._launch = SimpleNamespace(run_id=RUN, channel_id=CHANNEL, root_grant=GRANT.as_dict(),
        operation_nonce='3' * 32, installation_digest=digest_bytes(b'installation'),
        verify_no_dispatch_original=Mock(), check_runtime=Mock(),
        spawn_worker=Mock(side_effect=AssertionError('worker must not start')))
    return owner, io, scope, facts


def observe(owner, *, run_id=RUN, expected_identity=None):
    return owner._request(canonical_bytes({'protocol': 'phase.native.pipe', 'version': '1.3',
        'channel_id': CHANNEL, 'sequence': 1, 'kind': 'observe_file', 'run_id': run_id,
        'intent_digest': None, 'root_binding': GRANT.binding, 'locator': LOCATOR,
        'expected_identity': expected_identity}))[1]


def test_current_file2_precheck_reports_stable_multiple_links_only_as_presence(model):
    owner, io, scope, _ = model
    reply = observe(owner)
    assert reply['state'] == {'known': True, 'exists': True, 'length': 10,
        'digest': None, 'head_token': None}
    assert reply['native']['link_count'] == 2
    assert reply['native']['native_identity'] == IDENTITY.as_dict()
    assert reply['handles_finalized'] is True
    scope.assert_file_name.assert_called_once()
    io.hash_file.assert_not_called()
    assert not owner._consumed
    owner._launch.spawn_worker.assert_not_called()


@pytest.mark.parametrize('fault,code', [
    ('root', 'ntfs.granted_root_identity_mismatch'), ('reparse', 'ntfs.reparse_forbidden'),
    ('name', 'ntfs.object_identity_mismatch'), ('links', 'ntfs.file2_observation_changed'),
    ('length', 'ntfs.file2_observation_changed'), ('volume', 'ntfs.observer_volume_mismatch'),
    ('close', 'ntfs.handle_close_unknown'), ('live_handle', 'ntfs.observer_handle_finalization_unknown'),
])
def test_precheck_does_not_attest_presence_on_observation_failure(model, fault, code):
    owner, io, scope, facts = model
    if fault == 'root':
        scope.assert_bound.side_effect = PhaseError(code)
    elif fault == 'reparse':
        io.assert_object.side_effect = PhaseError(code)
    elif fault == 'name':
        scope.assert_file_name.side_effect = PhaseError(code)
    elif fault in ('links', 'length'):
        io.assert_object.side_effect = [facts, facts | {fault: facts[fault] + 1}]
    elif fault == 'volume':
        io.identity.return_value = native.NativeIdentity(8, IDENTITY.file_id)
    elif fault == 'close':
        @contextmanager
        def leaf(*args, **kwargs):
            yield object()
            raise PhaseError(code)
        io.child.side_effect = leaf
    elif fault == 'live_handle':
        io._handles.append(object())
    with pytest.raises(PhaseError, match=code):
        observe(owner)
    owner._launch.spawn_worker.assert_not_called()


@pytest.mark.parametrize('mode', ['inspection', 'historical', 'after_dispatch', 'identity_bound'])
def test_multilink_observation_is_not_allowed_outside_current_destination_precheck(model, mode):
    owner, _, _, _ = model
    owner._inspection_only = mode == 'inspection'
    owner._consumed = mode == 'after_dispatch'
    with pytest.raises(PhaseError, match='ntfs.file2_observation_changed'):
        observe(owner, run_id='historical' if mode == 'historical' else RUN,
            expected_identity=IDENTITY.as_dict() if mode == 'identity_bound' else None)


@pytest.mark.parametrize('links', [0, 1])
def test_destination_precheck_preserves_single_link_and_invalid_count_behavior(model, links):
    owner, io, _, facts = model
    facts['links'] = links
    if links == 0:
        with pytest.raises(PhaseError, match='ntfs.file2_observation_changed'):
            observe(owner)
    else:
        assert observe(owner)['state']['digest'] == io.hash_file.return_value[0]
    io.hash_file.assert_called_once()


@pytest.mark.parametrize('field,value', [('locator', 'other.bin'), ('handles_finalized', False)])
@pytest.mark.skipif(sys.platform != 'linux', reason='Linux Core channel')
def test_core_side_rejects_malformed_precheck_ack(model, field, value):
    from phase_tool.mutation.ntfs.channel import NativeChannelError
    owner, _, _, _ = model
    reply = observe(owner) | {field: value}
    authority = SimpleNamespace(_usable=Mock(), _file2=True, _inspection_only=False,
        _dispatch_attempted=False, _run_id=RUN, _grant_bytes=canonical_bytes(GRANT.as_dict()),
        _observations={}, channel=SimpleNamespace(possible_dispatch=False,
            observe_file=Mock(return_value=reply)))
    with pytest.raises(NativeChannelError, match='ntfs.file2_precheck_unknown') as caught:
        file2_execution.observe_file2_destination(authority, run_id=RUN,
            root_binding=GRANT.binding, locator=LOCATOR)
    assert caught.value.possible_dispatch is False
    assert authority._observations == {}


@pytest.fixture(scope='module')
def catalog():
    from .owner_directory_test_data import synthetic_catalog
    return synthetic_catalog().check()


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux Core and evidence store')
@pytest.mark.parametrize('fault', [None, 'finish_lost', 'unsafe_observation', 'invalid_observation_ack'])
def test_core_refusal_publishes_only_after_proven_no_dispatch(model, tmp_path, catalog, fault):
    import base64
    from pathlib import Path
    from phase_tool.application import PhaseApplication
    from phase_tool.command_result import validate_command_result
    from phase_tool.installation import _NativeFileCreateInstallation, _linux_filesystem_type
    from phase_tool.mutation.ntfs import owner_directory_installation as factory
    from phase_tool.mutation.ntfs.channel_v4 import LinuxNativeChannelV4
    from phase_tool.mutation.ntfs.owner_directory_authorities import _OwnerDirectoryFile2Authority
    from .owner_directory_test_data import owner_document

    if _linux_filesystem_type(tmp_path) != 'ext4':
        pytest.skip('native evidence store requires ext4')
    owner, io, scope, _ = model

    document = owner_document(catalog, directory=tmp_path)
    config = canonical_bytes(document)
    file2 = next(row for row in document['manifests'] if row['role'] == 'File2')
    raw = base64.b64decode(file2['manifest_base64'])
    binding, history = factory._owner_directory_bindings_with_catalog(configuration_bytes=config,
        expected_configuration_digest=digest_bytes(config), manifest_bytes=raw,
        expected_manifest_digest=file2['manifest_digest'], _catalog=catalog)
    manifest = parse_json_bytes(raw)
    owner._launch.root_grant = manifest['root_grants'][0]
    owner._launch.installation_digest = binding.manifest_digest
    io.identity.return_value = native.NativeIdentity(
        owner._launch.root_grant['native_identity']['volume_serial'], 'c' * 32)
    if fault == 'unsafe_observation':
        scope.assert_file_name.side_effect = PhaseError('ntfs.object_identity_mismatch')

    # Replace only the cross-process transport, with real framed requests,
    # parent request handling, ACK checks and both sides' state transitions.
    channel = object.__new__(LinuxNativeChannelV4)
    channel._owner = os.getpid(), threading.get_ident()
    channel._gate = threading.Lock()
    channel._sequence = 0
    channel._failed = channel._sealed = channel._inspection_only = channel._possible_dispatch = False
    channel._finish_attempted = False
    channel.channel_id = CHANNEL
    channel._file2_terminal_projection = None
    requests = []
    reply = bytearray()

    def write(frame, deadline):
        request = parse_json_bytes(frame[9:-1])
        requests.append(request['kind'])
        assert request['kind'] in {'observe_file', 'finish_without_execution'}
        common, answer = owner._request(frame[9:-1])
        if fault == 'finish_lost' and request['kind'] == 'finish_without_execution':
            raise OSError('modeled lost finish ACK')
        if fault == 'invalid_observation_ack' and request['kind'] == 'observe_file':
            answer['handles_finalized'] = False
        raw_reply = canonical_bytes(common | {'ok': True, 'value': answer, 'error': None})
        reply.extend(f'{len(raw_reply):08x}\n'.encode() + raw_reply + b'\n')

    def read(size, deadline):
        assert len(reply) >= size
        data = bytes(reply[:size])
        del reply[:size]
        return data

    channel._write, channel._read = write, read
    auth = _OwnerDirectoryFile2Authority(binding, catalog.profile('File2'),
        canonical_bytes(manifest['root_projections']), channel, run_id=RUN,
        operation_nonce=owner._launch.operation_nonce)
    installed = _NativeFileCreateInstallation(binding, auth, history_bindings=history)
    app = PhaseApplication(catalog.registry, installation=installed)
    prep = Path(manifest['preparation_root'])
    candidate, payload = prep/'candidate.json', prep/'payload'
    candidate.write_bytes(canonical_bytes({'operation_id': RUN, 'target_locator': LOCATOR,
        'input_binding': 'payload', 'idempotency_key': RUN}))
    payload.write_bytes(b'local modeled input')
    exact = manifest['contract']
    evidence_root = Path(manifest['evidence_root'])
    run_root = evidence_root/'.phase'/'runs'/RUN
    run_root.parent.mkdir(parents=True, mode=0o700)
    terminal_path = run_root/'attachments'/'native-terminal-proof.json'
    response = app.run('execute', contract_binding=exact['id']+'@'+exact['version'],
        contract_digest=exact['package_digest'], candidate_path=candidate, evidence_root=evidence_root,
        run_id=RUN, input_paths={'payload': payload},
        root_bindings={name: Path(path) for name, path in manifest['root_projections'].items()},
        timestamp='2026-10-26T00:00:00Z')
    result = response.payload
    validate_command_result(result, catalog.registry)
    assert result['success'] is False
    if fault:
        assert response.exit_code == 40 and result['error'] == 'ntfs.native_lifecycle_unresolved', result
        assert result['possible_dispatch'] is False and result['terminal_status'] is None
        assert result['inspection_required'] is True and result['retry_authorized'] is False
        assert requests == (['observe_file'] if fault == 'unsafe_observation' else
            ['observe_file', 'finish_without_execution'])
        assert owner._no_dispatch_finished is (fault in {'finish_lost', 'invalid_observation_ack'})
        assert not terminal_path.exists() and not (run_root/'receipt.json').exists()
    else:
        assert response.exit_code == 10 and result['error'] == 'target.destination_exists', result
        receipt = parse_json_bytes((run_root/'receipt.json').read_bytes())
        terminal = parse_json_bytes(terminal_path.read_bytes())
        physical = terminal['physical']
        proof.verify_native_terminal_proof(binding, run_root, receipt)
        assert result['mutation_attempted'] is False
        assert result['receipt_digest'] is not None
        assert receipt['terminal_status'] == 'rejected'
        assert receipt['execution_disposition'] == 'not_executed'
        assert receipt['mutation_attempted'] is False
        assert receipt['blockers'] == ['target.destination_exists']
        assert physical['possible_dispatch'] is False
        assert physical['no_dispatch_finalization']['worker_count'] == 0
        assert physical['no_dispatch_finalization']['worker_started'] is False
        assert physical['observations']['pre_operation']['observation']['native']['link_count'] == 2
        assert requests == ['observe_file', 'finish_without_execution']
        owner._launch.verify_no_dispatch_original.assert_called_once_with(None)
        assert owner._consumed and owner._no_dispatch_finished
        # A presence-only sample is not valid as post-operation evidence or
        # as proof supporting an unrelated rejection.
        for invalid_receipt, invalid_terminal in [(receipt | {'blockers': ['other']}, terminal),
                (receipt, deepcopy(terminal))]:
            if invalid_terminal is not terminal:
                slots = invalid_terminal['physical']['observations']
                slots['post_operation'] = slots.pop('pre_operation')
            with pytest.raises(PhaseError, match='ntfs.file2_observer_response_shape'):
                proof._facts(binding, manifest, invalid_receipt, invalid_terminal)
    owner._launch.spawn_worker.assert_not_called()
    assert not (run_root/'intent.json').exists()
