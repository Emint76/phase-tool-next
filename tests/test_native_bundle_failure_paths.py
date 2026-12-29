"""Portable fault models for exact bundle failure ownership; no NTFS effects."""
from types import SimpleNamespace
import time
import unittest
from unittest.mock import Mock,patch

from phase_tool.canonical import canonical_bytes,digest_bytes,parse_json_bytes
from phase_tool.errors import PhaseError
from phase_tool.mutation.ntfs.native import NativeIO,NativeIdentity
from phase_tool.mutation.ntfs.bundle_observation import _BundleHandlePins
from phase_tool.mutation.ntfs.bundle_effect import _bundle_mutation_call
from phase_tool.mutation.ntfs import bundle_execution as worker
from .test_native_bundle_protocol import projection,CHANNEL


class BundlePublicationObservationGenerationTests(unittest.TestCase):
    @staticmethod
    def _fixture():
        from .test_native_bundle2_prepared import native_stage

        project = projection()
        value = worker._bundle_projection_value(project)
        native = native_stage(project)
        manifest = {'contract': value['contract'], 'root_grants': [value['grant']],
                    'native_read_installation_version': '1.6',
                    'bundle_evidence': {'version': '1.0', 'generation': 'D0'}}
        # The verified Original projection for failed_no_effect at an existing
        # destination keeps its observed identity but has no creation binding.
        original = dict(role='Bundle1', manifest=manifest, directory_binding=None,
                        plan={'effects': [value['effect']]}, projection=project,
                        target_identity=native['native_identity'])
        state = dict(known=True, exists=True, digest=project.content_digest,
                     length=project.content_length, head_token=None)
        current = dict(bundle_observation_version='1.1', state=state, native=native,
                       grant=value['grant'], locator='bundle', handles_finalized=True)
        historical = dict(current, bundle_observation_version='1.0', native={
            key: item for key, item in native.items()
            if key not in ('directory_count', 'directory_bindings_digest')})
        return original, current, historical

    def test_failed_no_effect_d0_rejects_historical_observation_on_replay(self):
        from phase_tool.mutation.ntfs.publication_observe import classify_publication_observation

        original, _, historical = self._fixture()
        with self.assertRaisesRegex(PhaseError, r'ntfs\.bundle_observer_binding_mismatch'):
            classify_publication_observation(original, historical, replay=True)

    def test_failed_no_effect_d0_reads_current_observation_without_proving_publication(self):
        from phase_tool.mutation.ntfs.publication_observe import classify_publication_observation

        original, current, _ = self._fixture()
        for replay in (False, True):
            with self.subTest(replay=replay):
                self.assertIs(classify_publication_observation(original, current, replay=replay), False)

    def test_historical_original_still_accepts_historical_observation_on_replay(self):
        from phase_tool.mutation.ntfs.publication_observe import classify_publication_observation

        original, _, historical = self._fixture()
        del original['manifest']['bundle_evidence']
        self.assertIs(classify_publication_observation(original, historical, replay=True), True)

    def test_d0_original_with_creation_binding_still_verifies_current_observation(self):
        from phase_tool.mutation.ntfs.publication_observe import classify_publication_observation

        original, current, _ = self._fixture()
        original['directory_binding'] = {key: current['native'][key]
            for key in ('directory_count', 'directory_bindings_digest')}
        for replay in (False, True):
            with self.subTest(replay=replay):
                self.assertIs(classify_publication_observation(original, current, replay=replay), True)


class BundleFailureOwnershipTests(unittest.TestCase):
    def test_create_handle_registered_before_trace_fault_and_closed_once(self):
        io=object.__new__(NativeIO);io._handles={}
        io.kernel=SimpleNamespace(CloseHandle=Mock(return_value=1))
        handle=io._adopt(21,directory=True);trace_error=PhaseError('injected.trace')
        trace=SimpleNamespace(collect=Mock(side_effect=trace_error));errors=[]
        with self.assertRaises(PhaseError)as caught:
            with _BundleHandlePins()as pins:
                _bundle_mutation_call(io,trace,errors,Mock(return_value=handle),_pins=pins)
        self.assertIs(caught.exception,trace_error)
        io.kernel.CloseHandle.assert_called_once_with(21)
        self.assertEqual(handle.finalization_state,'closed');self.assertEqual(io._handles,{})
        self.assertEqual(errors,[])

    def test_native_primary_survives_trace_fault_without_another_native_call(self):
        native=PhaseError('injected.native');secondary=PhaseError('injected.trace')
        call=Mock(side_effect=native);trace=SimpleNamespace(collect=Mock(side_effect=secondary));errors=[]
        with self.assertRaises(PhaseError)as caught:
            _bundle_mutation_call(object(),trace,errors,call)
        self.assertIs(caught.exception,native);self.assertEqual(errors,[secondary])
        call.assert_called_once();trace.collect.assert_called_once()

    def test_worker_retains_primary_transport_and_seal_error_after_all_closes(self):
        primary=PhaseError('injected.first_pass');transport=PhaseError('injected.send');close=PhaseError('injected.seal')
        class Pipe:
            def send_frame(self,*a):raise transport
            def seal(self):raise close
        pipe=Pipe();source=SimpleNamespace(first_pass=Mock(side_effect=primary))
        project=projection()
        with patch.object(worker,'WindowsPipeFrames',Pipe),patch.object(worker.os,'name','nt'), \
                patch.object(worker,'_BundleWorkerInput',return_value=source):
            with self.assertRaises(PhaseError)as caught:
                worker.run_bundle_worker(pipe,project,CHANNEL,_transfer_deadline_ns=1)
        failure=caught.exception
        self.assertEqual(failure.code,'ntfs.worker_completion_or_finalization_unavailable')
        self.assertIs(failure.primary_error,primary);self.assertIs(failure.transport_error,transport)
        self.assertIs(failure.finalization_error,close);self.assertIs(failure.__cause__,transport)
        self.assertFalse(failure.details['worker_exit_established']);source.first_pass.assert_called_once()

    def effect_boundaries(self, *, metadata_failure=False, before_failure=False, stage=None):
        """Reuse the adopted-handle model at the native I/O boundaries."""
        class IO(NativeIO):
            def __init__(self):
                self._handles = {}
                self.kernel = SimpleNamespace(CloseHandle=Mock(return_value=1))
                self.counter, self.ack, self.mutation_state = 20, 0, 'active'
                self.bodies = {}
                self.rename = Mock(side_effect=AssertionError('negative must not rename'))
                self.flush_namespace = Mock()

            def identity(self, handle):
                if stage is not None and handle.value == 21:
                    return NativeIdentity.parse(stage['native_identity'])
                return NativeIdentity(stage['stat_identity']['device'] if stage else 7, ('0' * 30) + format(handle.value, '02x'))

            def child(self, *args, **kwargs):
                if before_failure:
                    raise PhaseError('injected.before_sample')
                raise PhaseError('ntfs.open_failed', details={'ntstatus': '0xc0000034'})

            def create_exclusive(self, *args, directory, **kwargs):
                self.counter += 1
                self.bodies[self.counter] = bytearray()
                return self._adopt(self.counter, directory=directory)

            def directory_stat_identity(self, *args):
                return stage['stat_identity'] if stage is not None else {'device': 7, 'inode': 22}

            def write_chunk(self, handle, data, *, offset, expected):
                body = self.bodies[handle.value]
                assert offset == len(body) and self.identity(handle) == expected
                body.extend(data)
                self.ack += len(data)
                return len(data)

            def flush_file(self, *args):
                pass

            def hash_file(self, handle, length):
                if metadata_failure:
                    raise PhaseError('injected.metadata_readback')
                body = self.bodies[handle.value]
                assert len(body) == length
                return digest_bytes(bytes(body)), length

            def seal_mutations(self):
                self.mutation_state = 'sealed'

        io = IO()

        class Lock:
            def __init__(self, *args):
                self.state, self.events = 'open', []

            def assert_held(self):
                assert self.state == 'held'

            def __enter__(self):
                self.state = 'held'
                return self

            def __exit__(self, *args):
                self.state = 'closed'

        class Scope:
            def __init__(self, *args, **kwargs):
                self.parent = io._adopt(10, directory=True)
                self.parent_identity = io.identity(self.parent)
                self.name = 'bundle'

            def assert_bound(self):
                assert self.parent.value in io._handles

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.parent.close()

        trace = SimpleNamespace(collect=Mock(), snapshot=Mock(return_value={}))
        boundaries = {'NativeMutationIO': Mock(return_value=io), 'NativeRootMutex': Lock,
                      'NativeScopedTarget': Scope, '_MutationTrace': Mock(return_value=trace)}
        return io, boundaries

    def test_written_metadata_then_readback_fault_is_indeterminate_with_lower_bound(self):
        from phase_tool.mutation.ntfs import bundle_effect as effect_module
        project=projection();value=worker._bundle_projection_value(project)
        grant=SimpleNamespace(as_dict=lambda:value['grant'])
        io, boundaries = self.effect_boundaries(metadata_failure=True)
        class Source:
            _qualification_exchange = False

            def __init__(self):self.projection=project;self._go_attempted=True;self.complete=False;self.drained=0
            def _check(self):pass
            def finish_remaining(self):self.drained+=1;self.complete=True
            def stream_facts(self):return {'model':True}
        source=Source()
        with patch.object(worker,'_BundleWorkerInput',Source), patch.multiple(effect_module, **boundaries):
            receipt,evidence=effect_module.execute_bundle_create(grant,value['effect'],source,
                run_id=value['context']['run_id'],timestamp=value['timestamp'])
        self.assertEqual(receipt['status'],'indeterminate');self.assertIsNone(receipt['bytes_written'])
        self.assertFalse(receipt['after']['known']);self.assertGreater(io.ack,0)
        self.assertEqual(evidence['acknowledged_bytes_written_lower_bound'],io.ack)
        self.assertEqual(evidence['primary_error']['code'],'injected.metadata_readback')
        self.assertEqual(evidence['handle_finalization'],'closed');self.assertEqual(io._handles,{})
        self.assertEqual(source.drained,1);self.assertFalse(evidence['worker_exit_established'])

    def create_model(self, project, drift=None):
        """Real creation, stream and tree verifier; model only the OS/pipe boundary."""
        from .test_native_bundle_protocol import BundleWorkerInputTests, frames
        from .test_native_bundle2_prepared import native_stage
        from phase_tool.mutation.ntfs import bundle_effect
        from phase_tool.mutation.ntfs.bundle_prepared import prepared_ack
        value = worker._bundle_projection_value(project)
        stage = native_stage(project)
        io, boundaries = self.effect_boundaries(stage=stage)
        model = BundleWorkerInputTests()
        pipe, source = model.source(project, frames(project,1)+frames(project,2))
        source.first_pass()
        source.accept_go(model.go(source))
        pipe.send_frame = lambda raw, deadline: pipe.rows.append(canonical_bytes(
            prepared_ack(parse_json_bytes(raw), 'sha256:'+'8'*64, 'sha256:'+'9'*64)))
        children = {}
        create, identity = io.create_exclusive, io.identity
        sample = -1

        def add(parent, name, **kwargs):
            child = create(parent, name, **kwargs)
            children.setdefault(parent.value, {})[name] = child.value, child.directory
            return child

        def fid(number):
            if number == 24 and sample == drift:
                return NativeIdentity(stage['stat_identity']['device'], '00'*8+'ff'*8)
            return identity(SimpleNamespace(value=number))

        def child(parent, name, **kwargs):
            if parent.value == 10:
                raise PhaseError('ntfs.open_failed', details={'ntstatus':'0xc0000034'})
            number, directory = children[parent.value][name]
            return io._adopt(number, directory=directory)

        def stat(handle, expected, directory):
            self.assertEqual(directory,handle.directory)
            self.assertEqual(io.identity(handle), expected)
            return {'links':1, 'length':len(io.bodies[handle.value])}

        def pair(handle, expected):
            nonlocal sample
            # Once before creation; then twice per verifier pass.
            if children.get(handle.value):
                sample += 1
            return stage['stat_identity']

        io.identity = lambda h: fid(h.value)
        io.create_exclusive, io.child = add, child
        io.directory_stat_identity, io.assert_object = pair, stat
        io.entries = lambda h, limit: {name:{'file_id':fid(number).file_id,'directory':directory}
            for name,(number,directory) in reversed(list(children[h.value].items()))}
        io.info = lambda h: {'links':1}
        io.read_chunks = lambda h, limit: [bytes(io.bodies[h.value])]
        io.rename = Mock(return_value={'effect_state':'committed'})
        boundaries['NativeScopedTarget'].assert_directory_name = lambda *args: None
        with patch.multiple(bundle_effect, **boundaries):
            receipt, physical = bundle_effect.execute_bundle_create(
                SimpleNamespace(as_dict=lambda:value['grant']), value['effect'], source,
                run_id=value['context']['run_id'], timestamp=value['timestamp'])
        self.assertFalse(io._handles)
        return receipt, physical, io.rename.call_count

    def test_creation_binding_survives_rename_and_rejects_directory_only_drift(self):
        from .test_native_bundle2_prepared import b2_projection, native_stage
        for project in (projection(), b2_projection()):
            receipt, physical, renames = self.create_model(project)
            self.assertEqual(receipt['status'], 'applied_verified', physical['primary_error'])
            self.assertEqual(renames, 1)
            self.assertEqual(physical['directory_binding']['directory_bindings_digest'],
                             native_stage(project)['directory_bindings_digest'])
            for cut in (0, 2, 4):
                with self.subTest(worker=physical['native_bundle_create_version'], cut=cut):
                    receipt, failed, renames = self.create_model(project, cut)
                    self.assertEqual(receipt['status'], 'indeterminate')
                    self.assertFalse(receipt['after']['known'])
                    self.assertEqual(failed['primary_error']['code'], 'ntfs.bundle_directory_binding_mismatch')
                    self.assertEqual(renames, int(cut == 4))
                    if 'prepared_checkpoint' in failed:
                        self.assertEqual(failed['prepared_checkpoint']['ack'] is None, cut == 0)

    def test_worker_parent_and_postcondition_generations(self):
        import os
        from copy import deepcopy
        from .test_native_bundle2_prepared import b2_projection
        from .test_native_bundle2_recovery import witness_parent
        for project in (projection(), b2_projection()):
            value = worker._bundle_projection_value(project)
            grant, effect, context = value['grant'], value['effect'], value['context']
            receipt, physical, _ = self.create_model(project)
            physical['rename'].update(api='NtSetInformationFile', **{'class':10},
                replace_if_exists=False, rename_flags=0, return_status='0x00000000',
                io_status='0x00000000', source_identity=physical['stage_identity'], leaf='bundle')
            physical['mutation_trace'] = dict(capture_complete=True, capture_errors=[],
                                              unacknowledged_records_upper_bound=0)
            observation = dict(bundle_observation_version='1.1', state=receipt['after'], grant=grant,
                               locator='bundle', handles_finalized=True, native=deepcopy(physical['after']))
            reply = witness_parent() | dict(parent_execution_version=context['worker_version'],
                context=context, post_observation=observation, ingress_state='consumed',
                completion=dict(worker_completion_version=context['worker_version'], context=context,
                    pid=os.getpid(), effect_receipt=receipt, physical_evidence=physical,
                    error=None, worker_exit_established=False))
            reply['process_witness']['pid'] = os.getpid()
            kwargs = dict(grant_data=grant, effect=effect, projection=project)

            def verify(legacy=False):
                checked = worker.validate_bundle_parent_completion(reply, context=context,
                    grant_data=grant, effect=effect, legacy=legacy)
                return worker.validate_bundle_parent_finalization(reply, checked, legacy=legacy, **kwargs)

            # Stock saved-proof intake, with only Original storage modeled.
            from types import SimpleNamespace
            from phase_tool.mutation.ntfs.proof import _facts
            from unittest.mock import Mock
            installed = {'contract': value['contract'], 'root_grants': [grant],
                         'native_read_installation_version': '1.9' if 'prepared_checkpoint' in physical else '1.6'}
            current = installed | {'bundle_evidence': {'version': '1.0', 'generation': 'D0'}}
            terminal = dict(run_id=context['run_id'], evidence={'intent_digest':context['intent_digest']},
                            effect_receipts=[receipt], execution_disposition='executed', mutation_attempted=True)
            saved = dict(common_guard_finalized=True, idempotency=dict(enter_started=True, entered=True,
                finalized=True), physical=dict(run_id=context['run_id'], local_channel_sealed=True,
                server_ingress_sealed=True, parent_safety_established=True, no_dispatch_safety_established=False,
                observations={}, possible_dispatch=True, no_dispatch_finalization=None, parent_response=reply))

            def replay(manifest):
                return _facts(SimpleNamespace(read=Mock(return_value=project)), manifest, terminal, saved, replay=True)

            self.assertEqual(verify(), observation)
            self.assertEqual(replay(current)[0], context['operation_nonce'])
            with self.assertRaisesRegex(PhaseError, 'worker_physical_binding_mismatch'):
                replay(installed)
            if 'prepared_checkpoint' in physical:
                checkpoint = physical['prepared_checkpoint']
                ack = checkpoint.pop('ack')
                checkpoint['ack'] = None
                with self.assertRaises(PhaseError):
                    verify()
                checkpoint['ack'] = ack
            origin = physical['directory_binding']
            self.assertEqual(worker.bundle_postcondition(observation,origin=origin,**kwargs)[0], 'pass')
            observation['native']['directory_bindings_digest'] = 'sha256:'+'f'*64
            self.assertEqual(worker.bundle_postcondition(observation,origin=origin,**kwargs)[0], 'fail')
            with self.assertRaisesRegex(PhaseError, 'worker_observer_mismatch'):
                verify()
            physical['after']['directory_bindings_digest'] = 'sha256:'+'f'*64
            with self.assertRaisesRegex(PhaseError, 'directory_binding_mismatch'):
                verify()
            # Exact previous nested formats. No legacy fallback on live intake.
            physical.pop('directory_binding')
            with self.assertRaises(PhaseError):
                verify()
            physical['native_bundle_create_version'] = '1.1' if 'prepared_checkpoint' in physical else '1.0'
            observation['bundle_observation_version'] = '1.0'
            for native in (observation['native'], physical['after']):
                for key in origin:
                    del native[key]
            if 'prepared_checkpoint' in physical:
                checkpoint = physical['prepared_checkpoint']
                message = checkpoint['message']
                for key in origin:
                    del message['native'][key]
                message['bundle_prepared_version'] = '1.0'
                checkpoint['ack']['prepared_message_digest'] = digest_bytes(canonical_bytes(message))
                with self.assertRaises(PhaseError):
                    verify(legacy=True)
                checkpoint['ack']['bundle_prepared_ack_version'] = '1.0'
            self.assertEqual(verify(legacy=True), observation)
            self.assertEqual(replay(installed)[0], context['operation_nonce'])
            with self.assertRaisesRegex(PhaseError, 'worker_physical_binding_mismatch'):
                replay(current)
            # Without dispatch there is no completion to identify the format.
            saved['physical'].update(parent_safety_established=False, no_dispatch_safety_established=True, possible_dispatch=False,
                parent_response=None, observations={'pre_operation':dict(run_id=context['run_id'],
                observation=observation)})
            with self.assertRaisesRegex(PhaseError, 'bundle_observer_binding_mismatch'):
                replay(current)
            with self.assertRaises(PhaseError):
                verify()
            self.assertEqual(worker.bundle_postcondition(observation,origin=None,**kwargs)[0], 'fail')

    def test_refused_prepared_ack_keeps_attempted_effect_in_actual_worker_terminal(self):
        from phase_tool.mutation.ntfs import bundle_effect, windows_pipe
        from phase_tool.mutation.ntfs.bundle_recovery_capture import run_bundle_worker_capture
        from phase_tool.mutation.ntfs.bundle_prepared import prepared_ack
        from .test_native_bundle2_prepared import b2_projection, native_stage
        from .test_native_bundle_protocol import Pipe, frames

        project = b2_projection()
        context = parse_json_bytes(project.context_bytes)
        stage = native_stage(project)
        first = frames(project, 1)
        go = canonical_bytes({'command': 'execute_bundle', 'context': context,
            'rewound_token': parse_json_bytes(worker._bundle_token(first[0], 'rewound')),
            'go_token': parse_json_bytes(worker._bundle_token(first[0], 'go'))})
        deadline = time.perf_counter_ns() + 29_000_000_000

        class AckPipe(Pipe):
            def __init__(self):
                super().__init__(first + [go] + frames(project, 2))
                self.sent = []
                self.seal = Mock()

            def send_frame(self, raw, selected_deadline):
                assert selected_deadline == deadline
                message = parse_json_bytes(raw)
                self.sent.append(message)
                if 'bundle_prepared_version' in message:
                    ack = prepared_ack(message, 'sha256:' + '8' * 64, 'sha256:' + '9' * 64)
                    original = ack['prepared_message_digest']
                    ack['prepared_message_digest'] = original[:-1] + ('1' if original[-1] == '0' else '0')
                    self.rows.append(canonical_bytes(ack))

        for before_failure in (False, True):
            with self.subTest(before_failure=before_failure):
                pipe = AckPipe()
                io, boundaries = self.effect_boundaries(before_failure=before_failure, stage=stage)
                verify_stage = Mock(return_value=stage)
                with patch.multiple(bundle_effect, verify_bundle_handle=verify_stage, **boundaries), \
                        patch.object(worker, 'WindowsPipeFrames', AckPipe), \
                        patch.object(windows_pipe, 'WindowsPipeFrames', AckPipe), \
                        patch.object(worker.os, 'name', 'nt'), \
                        patch('phase_tool.mutation.ntfs.bundle_recovery_terminal.windows_terminal') as terminal:
                    run_bundle_worker_capture(pipe, project, CHANNEL, _transfer_deadline_ns=deadline)
                terminal.assert_called_once()
                self.assertEqual(terminal.call_args.args, (pipe,))
                self.assertIs(terminal.call_args.kwargs['sending'], True)
                completion = parse_json_bytes(terminal.call_args.kwargs['raw'])
                self.assertEqual(completion['context'], context)
                self.assertIs(completion['worker_exit_established'], False)
                receipt, physical = completion['effect_receipt'], completion['physical_evidence']
                self.assertEqual(physical['namespace_flushed'], [])
                self.assertIsNone(physical['rename'])
                self.assertEqual(physical['handle_finalization'], 'closed')
                self.assertEqual(io._handles, {})
                io.rename.assert_not_called()
                self.assertNotIn(10, [call.args[0].value for call in io.flush_namespace.call_args_list])
                pipe.seal.assert_called_once_with()
                self.assertEqual(pipe.rows, [])
                if before_failure:
                    verify_stage.assert_not_called()
                    self.assertIsNone(receipt)
                    self.assertEqual(completion['error']['code'], 'ntfs.effect_outcome_unavailable')
                    self.assertEqual(physical['prepared_checkpoint'], {'message': None, 'ack': None})
                else:
                    verify_stage.assert_called_once()
                    self.assertIsNone(completion['error'])
                    self.assertEqual((receipt['attempted'], receipt['status']), (True, 'indeterminate'))
                    self.assertIs(receipt['after']['known'], False)
                    code = 'ntfs.bundle_prepared_ack_binding_mismatch'
                    self.assertEqual(physical['primary_error']['code'], code)
                    self.assertEqual(receipt['error']['code'], code)
                    self.assertEqual(physical['prepared_checkpoint'], {'message': pipe.sent[-1], 'ack': None})
                    self.assertEqual(physical['stream_binding']['complete'], True)
                    self.assertEqual(physical['stream_binding']['failed'], True)


if __name__=='__main__':unittest.main()
