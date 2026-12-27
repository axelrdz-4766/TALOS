"""Pure-stdlib encoding helpers for TALOS probes."""
from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import json
import zlib
from urllib.parse import quote, unquote

MAX_NODES = 200


def b64e(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    value = "".join(str(text or "").split())
    if not value:
        return b""
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        pass
    try:
        return base64.urlsafe_b64decode(
            padded.replace("-", "+").replace("_", "/")
        )
    except (binascii.Error, ValueError) as exc:
        raise ValueError("base64 inválido") from exc


def url_q(s: str) -> str:
    return quote(str(s), safe="")


def url_u(s: str) -> str:
    return unquote(str(s))


def hex_e(b: bytes) -> str:
    return bytes(b).hex()


def hex_d(s: str) -> bytes:
    try:
        return bytes.fromhex(str(s).strip())
    except ValueError as exc:
        raise ValueError("hex inválido") from exc


def xor(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("clave xor vacía")
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(bytes(data)))


def jwt_decode(token: str) -> dict:
    """Solo decodificación; no verifica firma."""
    parts = str(token or "").strip().split(".")
    if len(parts) not in (2, 3):
        raise ValueError("JWT inválido: se esperaban 2 o 3 partes")
    header = json.loads(b64d(parts[0]).decode("utf-8"))
    payload = json.loads(b64d(parts[1]).decode("utf-8"))
    return {
        "header": header,
        "payload": payload,
        "signature_present": len(parts) == 3,
    }


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    count = sum(1 for byte in data if 32 <= byte <= 126 or byte in (9, 10, 13))
    return count / len(data)


def _preview(data: bytes) -> str:
    from . import ensure_scripts_path

    ensure_scripts_path()
    from campaign_lib import clean_untrusted_inline

    text = data.decode("utf-8", errors="replace")
    return clean_untrusted_inline(text, 200)


def _candidates(data: bytes):
    out: list[tuple[str, bytes]] = []
    text: str | None
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        text = None
    if text is not None:
        compact = "".join(text.split())
        if compact:
            try:
                out.append(("base64", b64d(compact)))
            except (ValueError, binascii.Error):
                pass
            try:
                out.append(("base64url", b64d(compact)))
            except (ValueError, binascii.Error):
                pass
            try:
                if len(compact) % 2 == 0 and all(
                    ch in "0123456789abcdefABCDEF" for ch in compact
                ):
                    out.append(("hex", bytes.fromhex(compact)))
            except ValueError:
                pass
            try:
                if "%" in text:
                    out.append(("url", unquote(text).encode("utf-8")))
            except (UnicodeEncodeError, ValueError):
                pass
            try:
                rotated = codecs.decode(text, "rot_13").encode("utf-8")
                if _printable_ratio(rotated) > _printable_ratio(data):
                    out.append(("rot13", rotated))
            except (UnicodeEncodeError, ValueError):
                pass
    try:
        out.append(("gzip", gzip.decompress(data)))
    except (OSError, EOFError, zlib.error):
        pass
    try:
        out.append(("zlib", zlib.decompress(data)))
    except zlib.error:
        pass
    return out


def auto_decode_layers(data: bytes, max_depth: int = 3) -> list[dict]:
    original = bytes(data)
    max_size = 8 * max(1, len(original))
    frontier: list[tuple[bytes, str]] = [(original, "")]
    seen: set[bytes] = {original}
    results: list[dict] = []
    visited = 0
    for _depth in range(max(0, int(max_depth))):
        next_frontier: list[tuple[bytes, str]] = []
        for blob, recipe in frontier:
            for name, candidate in _candidates(blob):
                if candidate == blob or not candidate or len(candidate) > max_size:
                    continue
                if candidate in seen:
                    continue
                seen.add(candidate)
                visited += 1
                if visited > MAX_NODES:
                    break
                new_recipe = f"{recipe} -> {name}" if recipe else name
                ratio = _printable_ratio(candidate)
                score = ratio - 0.02 * len(new_recipe.split(" -> "))
                results.append(
                    {
                        "recipe": new_recipe,
                        "size": len(candidate),
                        "printable_ratio": round(ratio, 4),
                        "preview": _preview(candidate),
                        "_score": score,
                    }
                )
                next_frontier.append((candidate, new_recipe))
            if visited > MAX_NODES:
                break
        frontier = next_frontier
        if visited > MAX_NODES or not frontier:
            break
    results.sort(key=lambda item: (-item["_score"], item["size"], item["recipe"]))
    clean = []
    for item in results[:5]:
        item = dict(item)
        item.pop("_score", None)
        clean.append(item)
    return clean
