"""Pinned v3 installation; identical closed File1 tool and call owner."""
from . import g01_v3
from .g01_v2_mcp import _fixed_server


def _server(**startup):
    return _fixed_server(g01_v3, 'G01 v3 File1', startup)


def run_g01_v3_mcp(**startup):
    _server(**startup).run(transport='stdio')
    return 0
