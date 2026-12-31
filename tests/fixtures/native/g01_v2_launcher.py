"""Offline materializer: reuse the immutable startup and role bootstrap, no dynamic loading."""
from hashlib import sha256
from pathlib import Path


def render() -> bytes:
    raw = Path(__file__).with_name('qualification_fixed_native_g01_launcher_v1.py.in').read_bytes()
    if sha256(raw).hexdigest() != '34fd9c519b3f544e84fbfdea6ab14fbae97fc9fb661285a40751eb4247536b61':
        raise ValueError('G01 v1 launcher drift')
    # Owner2 requires exactly the one G01 binding outside the SDK roster.
    # Keep the donor's regular-file, link, reparse, size and digest checks.
    raw = raw.replace(b"    if extras:", b"    need(len(extras)==1)\n    if extras:")
    raw = raw.replace(b"scope=own.parent/'native-input-scope.json'",
                      b"scope=own.parent/'g01-creation-handle-test.json'")
    raw = raw.replace(b"in {'3.0','4.0'}and extras==", b"=='2.0' and extras==")
    start = raw.index(b"    if role=='prepare-input':")
    end = raw.index(b"    if role=='execute-mcp':", start)
    raw = raw[:start] + b"""    need(role in {'execute-mcp','inspect-mcp','core','worker','original','inspect'})
    need(outer['native_fixed_startup_version']=='2.0')
    from phase_tool.mutation.ntfs.experimental_file1 import _ExperimentalFile1Admission
    need(type(admission) is _ExperimentalFile1Admission)
""" + raw[end:]
    raw = raw.replace(b'inspection_mcp import run_native_prepared_mcp', b'g01_v2_mcp import run_g01_v2_mcp')
    return raw.replace(b'return run_native_prepared_mcp(', b'return run_g01_v2_mcp(')
