"""Installation-only G01 v3 File1 case. No caller path or directory creation."""
from contextlib import contextmanager
from functools import partial
from pathlib import Path
import stat
import uuid

from . import g01_v2 as protocol
from .c05_windows_transport import _opened_parent
from .native import _require

CUT, TOOL, request = protocol.CUT, protocol.TOOL, protocol.request
LAUNCHER = 'sha256:26276880560f8ebdd82c58bae10f59c8326895f1b04b8b967b852fee9e82715c'
CAMPAIGN = '49ee2ebb-1de7-40c5-b541-fe0a62ea1cd4'
FIXTURE = str(uuid.uuid5(uuid.UUID(CAMPAIGN), 'File1:0'))
RPC = 'g01v3-file1-00'
RUN = f'od2-{FIXTURE}-{RPC}'
frame = partial(protocol.frame, run=RUN, rpc=RPC)
dispatch = partial(protocol.dispatch, rpc=RPC)
disconnect = partial(protocol.disconnect, run=RUN, rpc=RPC)
WORK = Path('C:/Phase-G01-Work') / FIXTURE


def measure(program):
    """Measure before starting the live clock. Recheck on each side during use."""
    _require(WORK.is_absolute() and program.is_absolute() and '..' not in program.parts,
             'ntfs.g01_v3_path')
    for component in (*reversed(WORK.parents), WORK):
        info = component.lstat()
        _require(stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400,
                 'ntfs.g01_v3_directory')
    _require(not program.is_relative_to(WORK) and not WORK.is_relative_to(program),
             'ntfs.g01_v3_overlap')
    resolved = program.resolve(strict=True)
    actual = WORK.resolve(strict=True)
    _require(actual == WORK and not actual.is_relative_to(resolved)
             and not resolved.is_relative_to(actual) and info.st_ino > 0,
             'ntfs.g01_v3_identity')
    return dict(path=str(WORK), device=str(info.st_dev), file_id=str(info.st_ino))


def checked(program, pin):
    _require(measure(program) == pin, 'ntfs.g01_v3_work_binding')
    return WORK


@contextmanager
def records(program, pin):
    """Keep the C: no-delete ancestor chain open across the actual record I/O."""
    with _opened_parent(WORK) as (_, _, _, identity, _check):
        # Compare the approved stat fields to FileIdInfo on the retained HANDLE.
        # As in NativeIO.directory_stat_identity, FileId128 is little endian.
        root = checked(program, pin)
        _require(pin['device'] == str(identity.volume_serial)
                 and pin['file_id'] == str(int.from_bytes(bytes.fromhex(identity.file_id), 'little')),
                 'ntfs.g01_v3_work_binding')
        yield root
