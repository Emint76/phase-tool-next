"""Disposable filesystem components, never a physical G01 trial."""
import pytest

from phase_tool.errors import PhaseError
from phase_tool.canonical import canonical_bytes as enc, canonical_digest as digest


def prepare(tmp_path, monkeypatch, launch, binding):
    from phase_tool.mutation.ntfs import g01_v3 as case
    from tests.fixtures.native.g01_v3_launcher import render
    from tests.test_native_g01_v2 import token_for
    base, work = tmp_path / 'program', tmp_path / case.FIXTURE
    base.mkdir()
    work.mkdir()
    monkeypatch.setattr(case, 'WORK', work)
    if work.drive != 'C:':
        # Protocol fixtures only. The swap regression requires actual C: pins.
        from contextlib import contextmanager
        from phase_tool.mutation.ntfs.native import NativeIdentity

        @contextmanager
        def opened(root):
            info = root.stat()
            identity = NativeIdentity(info.st_dev, info.st_ino.to_bytes(16, 'little').hex())
            yield None, None, None, identity, None

        monkeypatch.setattr(case, '_opened_parent', opened)
    binding.update(g01_creation_handle_test_version='3.0', work=case.measure(base))
    snapshot = {'launcher.py': render(), 'g01-creation-handle-test.json': enc(binding)}
    for name, data in snapshot.items():
        (base / name).write_bytes(data)
    return token_for(launch, binding, case.RPC, launcher=render(), base=base), work, snapshot


def record_reader(token, launch, fault):
    from tests.test_native_g01_original_reader_witness_component import TestG01OriginalReaderWitness
    _, _, process, witness, request, first, closed = TestG01OriginalReaderWitness().owners()
    request.update(run_id=launch.run_id, operation_nonce=launch.operation_nonce,
                   installation_digest=launch.installation_digest, intent_digest=digest('intent'))
    launch._g01_original_reader = token
    token._record_original_reader(launch, process, witness, request, first, closed)
    if fault == 'reader-drift':
        from phase_tool.mutation.ntfs import g01_v3 as case
        import json
        path = case.WORK / 'g01-before-original-query-close.json'
        data = json.loads(path.read_bytes())
        data['request']['operation_nonce'] = 'wrong'
        path.write_bytes(enc(data))


def test_bound_directory(tmp_path, monkeypatch):
    from phase_tool.mutation.ntfs import g01_v3 as case
    program = tmp_path / 'program'
    program.mkdir()
    work = tmp_path / case.FIXTURE
    work.mkdir()
    monkeypatch.setattr(case, 'WORK', work)
    pin = case.measure(program)
    assert case.checked(program, pin) == work
    for key in ('path', 'device', 'file_id'):
        with pytest.raises(PhaseError):
            case.checked(program, dict(pin, **{key: 'foreign'}))
    for overlap in (work, tmp_path, work / 'nested'):
        with pytest.raises(PhaseError):
            case.checked(overlap, pin)
    work.rename(tmp_path / 'old')
    work.mkdir()
    with pytest.raises(PhaseError):
        case.checked(program, pin)


def test_pinned_clock_and_restart(tmp_path, monkeypatch):
    from phase_tool.mutation.ntfs import g01_v3 as case
    from tests.test_native_g01_v2 import setup_case, token_for
    launch, binding = setup_case(case)
    token, work, snapshot = prepare(tmp_path, monkeypatch, launch, binding)
    program = tmp_path / 'program'

    def restart(value, **options):
        return token_for(launch, value, case.RPC, base=program,
                         launcher=snapshot['launcher.py'], **options)

    assert token.deadline_ns == binding['case_deadline_ns']
    start = binding['case_started_ns']
    assert token.deadline_ns == start + 900_000_000_000
    for duration in (30_000_000_000, 899_999_999_999, 900_000_000_001):
        with pytest.raises(PhaseError, match='owner_clock_mismatch'):
            restart(dict(binding, case_deadline_ns=start + duration))
    with monkeypatch.context() as clock:
        clock.setattr('time.perf_counter_ns', lambda: start + 60_000_000_000)
        assert restart(binding).deadline_ns == token.deadline_ns
        clock.setattr('time.perf_counter_ns', lambda: token.deadline_ns)
        with pytest.raises(PhaseError, match='owner_clock_mismatch'):
            restart(binding)
    with pytest.raises(PhaseError, match='source_graph'):
        restart(binding, drift=True)
    with pytest.raises(PhaseError, match='work_binding'):
        restart(dict(binding, work=dict(binding['work'], path=str(program))))
    (work / 'g01-v2-request.json').write_bytes(enc(case.frame(launch.invocation['request'])))
    token.claim_mcp_dispatch()
    before = {p.name: p.read_bytes() for p in work.iterdir()}
    fresh = restart(binding)
    with pytest.raises(PhaseError, match='g01_v3_reuse'):
        fresh.claim_mcp_dispatch()
    assert {p.name: p.read_bytes() for p in work.iterdir()} == before
    assert {p.name: p.read_bytes() for p in program.iterdir()} == snapshot


def test_dispatch_swap_at_exclusive_create(tmp_path, monkeypatch):
    """Use actual C: directory sharing, not a simulated Worker or a timing race."""
    from phase_tool.mutation.ntfs import g01_creation_handle_test as g, g01_v3 as case
    from tests.test_native_g01_v2 import setup_case
    if tmp_path.drive != 'C:':
        pytest.skip('requires disposable C: NTFS temp root')
    launch, binding = setup_case(case)
    token, work, _ = prepare(tmp_path, monkeypatch, launch, binding)
    (work / 'g01-v2-request.json').write_bytes(enc(case.frame(launch.invocation['request'])))
    moved = tmp_path / 'moved'
    foreign = tmp_path / 'foreign'
    foreign.mkdir()
    writer = g._write_raw
    attempts = []

    def swap_then_write(path, value):
        assert path == work / 'g01-v2-dispatch.json'
        attempts.append(path)
        try:
            work.rename(moved)
        except PermissionError as error:
            assert error.winerror in (5, 32)
        else:
            foreign.rename(work)
        writer(path, value)

    monkeypatch.setattr(g, '_write_raw', swap_then_write)
    token.claim_mcp_dispatch()
    assert len(attempts) == 1
    assert not (work if moved.exists() else foreign).joinpath('g01-v2-dispatch.json').exists()
    assert (work / 'g01-v2-dispatch.json').is_file()
    work.rename(moved)  # positive control: no leaked pin after the call
