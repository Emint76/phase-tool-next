"""File2 identity projection over the existing live channel; no NTFS dispatch."""
import hashlib
from importlib.resources import files
import sys
from types import SimpleNamespace

import pytest

from phase_tool.canonical import canonical_bytes
from phase_tool.errors import PhaseError


IDENTITY = {'volume_serial': '1234567890abcdef', 'file_id': 'ab' * 16}
CONTEXT = {'run_id': 'file2-checked-run'}
GRANT = {'root_binding': 'result_root'}
TARGET = {'root_binding': 'result_root', 'relative_locator': 'result.bin'}
EFFECT = {'effect_id': 'effect', 'target': TARGET}


def test_native_v5_keeps_exact_historical_implementation_bytes():
    raw = files('phase_tool').joinpath('mutation', 'ntfs', 'authority.py').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == 'a568ea8fe3a05369e044725f6f12f8b803b076206ddeb9d8d777944f0bffde13'


@pytest.mark.parametrize('mode', ['same', 'substituted', 'unchecked', 'other_run', 'other_leaf', 'inspect_only', 'known', 'explicit'])
@pytest.mark.skipif(not sys.platform.startswith('linux'), reason='Linux File2 channel')
def test_only_closed_file2_failure_pins_same_live_post_observation(monkeypatch, mode):
    from phase_tool.mutation.ntfs import channel_v4 as channel, file2_execution as execution
    role = object.__new__(channel.LinuxNativeChannelV4)
    monkeypatch.setattr(channel.LinuxNativeChannelV4, '_usable', lambda self: None)
    role.channel_id = '11' * 16
    role._inspection_only = mode == 'inspect_only'
    projection = SimpleNamespace(context_bytes=canonical_bytes(CONTEXT), grant_bytes=canonical_bytes(GRANT),
                                 effect_bytes=canonical_bytes(EFFECT))
    role._file2_terminal_projection = None if mode == 'unchecked' else projection
    physical = {'after': {'native_identity': IDENTITY} if mode == 'known' else None}
    completion = {'effect_receipt': {'status': 'indeterminate'}, 'physical_evidence': physical}
    terminal = {'completion': completion}
    role._terminal_value_bytes = canonical_bytes(terminal)
    operations = []

    def complete(reply, **binding):
        assert reply == terminal and binding == {'context': CONTEXT, 'grant_data': GRANT, 'effect': EFFECT}
        operations.append('completion')
        return completion

    def finalize(reply, checked, **binding):
        assert checked is completion and binding == {'grant_data': GRANT, 'effect': EFFECT,
                                                        'expected_channel_id': role.channel_id}
        operations.append('finalization')
        return {'native': {'native_identity': IDENTITY}}

    monkeypatch.setattr(execution, 'validate_file2_parent_completion', complete)
    monkeypatch.setattr(execution, 'validate_file2_parent_finalization', finalize)
    monkeypatch.setattr(execution, 'validate_file2_observation', lambda observed, grant, locator: observed)

    def observe(self, **params):
        operations.append(params.get('expected_identity'))
        identity = {**IDENTITY, 'file_id': 'ff' * 16} if mode == 'substituted' else IDENTITY
        return {'native': {'exists': True, 'native_identity': identity}}

    monkeypatch.setattr(channel.LinuxNativeChannelV2, 'observe_file', observe)
    kw = dict(run_id='other' if mode == 'other_run' else CONTEXT['run_id'], root_binding=GRANT['root_binding'],
              locator='other.bin' if mode == 'other_leaf' else TARGET['relative_locator'])
    if mode == 'explicit':
        kw['expected_identity'] = IDENTITY
    if mode == 'substituted':
        with pytest.raises(PhaseError, match='ntfs.observer_identity_mismatch'):
            role.observe_file(**kw)
    else:
        role.observe_file(**kw)
    if mode in {'same', 'substituted'}:
        assert operations == ['completion', 'finalization', IDENTITY]
    else:
        assert operations == [IDENTITY if mode == 'explicit' else None]
