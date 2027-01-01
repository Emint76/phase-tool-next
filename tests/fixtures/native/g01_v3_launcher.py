"""Derive the installation-only v3 launcher from the exact v2 bootstrap."""
from hashlib import sha256
from .g01_v2_launcher import render as render_v2


def render():
    raw = render_v2()
    if sha256(raw).hexdigest() != '79281d60cbc60af59fba38e8451c3d10d3aee357aa55c71e60d4fade63631c9f':
        raise ValueError('G01 v2 launcher drift')
    return raw.replace(b'g01_v2', b'g01_v3')
