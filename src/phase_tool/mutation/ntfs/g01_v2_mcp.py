"""Installation-only, one call. No tool argument selects a cut or a receiver."""
import threading
from typing import Annotated

from mcp.server.fastmcp import Context, FastMCP
from pydantic import Field, StrictInt, StrictStr

from . import g01_v2 as case
from .experimental_file1 import _ExperimentalFile1Admission
from .inspection_mcp import _InspectionMCPCallOwner, _closed_arguments
from .native import _require


class _Owner(_InspectionMCPCallOwner):
    def _call_locked(self, run_id, request, **options):
        return super()._call_locked(run_id, request, _g01_rpc=self.rpc, **options)


def _server(**startup):
    return _fixed_server(case, 'G01 v2 File1', startup)


def _fixed_server(case, name, startup):
    admission = startup['_experimental_admission_context']
    _require(type(admission) is _ExperimentalFile1Admission, 'ntfs.g01_v2_role')
    doc = admission.document()
    _require(doc['experimental_admission_version'] == '2.0' and doc['fixture_uuid'] == case.FIXTURE,
             'ntfs.g01_v2_fixture')
    owner = _Owner(**startup)
    slot = threading.Lock()
    server = FastMCP(name, json_response=True)

    @server.tool(name=case.TOOL)
    def execute(ctx: Context, run_id: StrictStr, candidate_path: StrictStr,
                input_paths: dict[StrictStr, StrictStr],
                expected_inputs: dict[StrictStr, tuple[StrictStr, Annotated[StrictInt, Field(ge=0)]]],
                maximum_candidate_bytes: Annotated[StrictInt, Field(gt=0, le=1048576)] = 1048576) -> dict:
        _require(slot.acquire(blocking=False), 'ntfs.g01_v2_consumed')  # never released
        owner.rpc = ctx.request_id
        _require(owner.rpc == case.RPC and run_id == case.RUN, 'ntfs.g01_v2_rpc')
        return owner.execute_prepared(run_id, candidate_path, input_paths, expected_inputs, maximum_candidate_bytes)

    return _closed_arguments(server)


def run_g01_v2_mcp(**startup):
    _server(**startup).run(transport='stdio')
    return 0
