"""TALOS stdlib probe library: import http, state, codec, crypto, probe or scope.

No third-party dependencies: scripts under ``notes/`` can do
``from taloslab import http, state, codec, crypto, probe, scope``.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

__version__ = "1.0.0"

_MODULE_CACHE: dict[tuple[str, str], object] = {}


def _repo_root() -> Path:
    env = os.environ.get("TALOS_ROOT")
    if env:
        candidate = Path(env).expanduser().resolve()
        if (candidate / "scripts" / "campaign_lib.py").is_file():
            return candidate
    return Path(__file__).resolve().parents[2]


def _scripts_dir() -> Path:
    return _repo_root() / "scripts"


def _tools_dir() -> Path:
    return _repo_root() / "tools"


def ensure_scripts_path() -> Path:
    scripts = _scripts_dir()
    text = str(scripts)
    if text not in sys.path:
        sys.path.insert(0, text)
    return scripts


def load_script_module(alias: str, filename: str):
    path = _scripts_dir() / filename
    key = (alias, str(path))
    cached = _MODULE_CACHE.get(key)
    if cached is not None:
        return cached
    ensure_scripts_path()
    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"no se pudo cargar {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    _MODULE_CACHE[key] = module
    return module
