"""Helper that installs PermScope's _hook_runtime.py as sitecustomize.py in a temp dir."""
from __future__ import annotations

import os
import shutil


def write_sitecustomize(hook_dir: str) -> str:
    """Copy _hook_runtime.py into hook_dir/sitecustomize.py and return its path."""
    os.makedirs(hook_dir, exist_ok=True)
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_hook_runtime.py")
    dst = os.path.join(hook_dir, "sitecustomize.py")
    shutil.copyfile(src, dst)
    return dst
