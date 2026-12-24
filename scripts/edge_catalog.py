#!/usr/bin/env python3
"""Shared reader and fingerprint for the recon control-plane catalog.

The catalog lives in ``framework/recon/control-plane.tsv`` and is the single
source of paths used by ``tools/edge-probe`` and by the F1/F2 coverage gate.
Keeping the hash in the probe artifact lets the gate reject evidence gathered
with an old catalog.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = REPO_ROOT / "framework" / "recon" / "control-plane.tsv"


def catalog_path(path: str | Path | None = None) -> Path:
    if path is None:
        return DEFAULT_CATALOG
    return Path(path).expanduser().resolve()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_catalog(path: str | Path | None = None) -> dict[str, Any]:
    """Parse and validate the TSV catalog.

    Returns ``{"version", "hash", "path", "entries"}`` where each entry has
    ``method``, ``path``, ``tags`` and ``note``. Methods are restricted to
    GET and HEAD: the catalog is for safe discovery, not for mutations.
    """
    catalog = catalog_path(path)
    if not catalog.is_file():
        raise ValueError(f"no existe el catálogo {catalog}")
    version = "1"
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for number, raw in enumerate(
        catalog.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            match = line[1:].strip()
            if match.lower().startswith("version:"):
                version = match.split(":", 1)[1].strip() or version
            continue
        cells = raw.split("\t")
        if len(cells) < 3:
            raise ValueError(
                f"{catalog}:{number}: se esperaban METHOD<TAB>PATH<TAB>TAGS<TAB>NOTE"
            )
        method = cells[0].strip().upper()
        route = cells[1].strip()
        tags = [tag.strip() for tag in cells[2].split(",") if tag.strip()]
        note = cells[3].strip() if len(cells) > 3 else ""
        if method not in {"GET", "HEAD"}:
            raise ValueError(
                f"{catalog}:{number}: método no seguro '{method}' (sólo GET/HEAD)"
            )
        if not route.startswith("/"):
            raise ValueError(f"{catalog}:{number}: ruta inválida '{route}'")
        key = (method, route)
        if key in seen:
            raise ValueError(f"{catalog}:{number}: ruta duplicada {method} {route}")
        seen.add(key)
        entries.append(
            {"method": method, "path": route, "tags": tags, "note": note}
        )
    if not entries:
        raise ValueError(f"{catalog}: catálogo vacío")
    return {
        "version": version,
        "hash": sha256_file(catalog),
        "path": str(catalog),
        "entries": entries,
    }


def catalog_hash(path: str | Path | None = None) -> str:
    return parse_catalog(path)["hash"]
