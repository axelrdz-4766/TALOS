# taloslab — biblioteca stdlib para probes de TALOS

Uso desde un script en `notes/`:

```python
import os, sys
sys.path.insert(0, os.path.join(os.environ["TALOS_ROOT"], "tools"))
from taloslab import http, state, codec, crypto, probe, scope
```

## http

- `request(method, url, *, campaign=None, body=None, headers=None, timeout=15, tag="probe", note="", allow_redirects=False, record=True, resolve=None, max_chars=4000, raw=False, redact_body=False, verify_tls=False) -> dict`
  - `record=True` (default) genera expediente E1 vía `tools/http-record`.
  - `raw=True` usa `http.client` y guarda log redactado en `notes/raw-http/`.
  - `ok` significa transporte sin error; mirá `status` para el código HTTP.
- `download_file(url, out_path, *, campaign=None, timeout=30, resolve=None, headers=None, max_bytes=50*1024*1024) -> dict` (escribe siempre `0o644`, sin bit exec).
- `save_session(campaign, name, cookies)` / `load_session(campaign, name) -> dict` (`loot/sessions/<name>.json`, `0600`).

## state

- `apply(ops, campaign=None) -> list[str]` — batch atómico (facts, intents, assets, hipótesis, state).
- `facts_matching(substring, tag="VERIFIED", limit=20, campaign=None) -> list[dict]`.

## scope

- `check_host(host, campaign=None, resolve_dns=True) -> (bool, str)`.
- `check_url(url, campaign=None, resolve_ip=None, resolve_dns=True) -> (bool, str)`.

## codec

- `b64e(data)`, `b64d(text)`, `url_q(s)`, `url_u(s)`, `hex_e(b)`, `hex_d(s)`.
- `xor(data, key)`, `jwt_decode(token) -> dict` (no verifica firma).
- `auto_decode_layers(data, max_depth=3) -> list[dict]`.

## crypto

- `sha256_raw(data) -> str`, `sha512_raw(data) -> str` (stdlib hash equivalents).
- `length_extend(hash_name, original_digest_hex, original_data, append_data, key_len) -> (digest, glue_plus_append)`.
- `length_extend_key_search(hash_name, original_digest_hex, original_data, append_data, key_lengths) -> list[dict]`.

## probe

- `build_result(*, tag, verdict, observed, controls, artifacts, campaign=None, metrics=None) -> dict`
  - `verdict`: `CONFIRMED` (≥2 controles y `observed`) | `INCONCLUSIVE` | `REFUTED`.
  - Cada artefacto debe existir y ser no vacío.
- `write_result(path, **kwargs) -> dict` — escribe JSON pretty de forma atómica.

## Ejemplo

```python
import os, sys
sys.path.insert(0, os.path.join(os.environ["TALOS_ROOT"], "tools"))
from taloslab import http, probe
r = http.request("GET", "http://127.0.0.1:8080/status", tag="status")
print(r["status"], r["ok"])
probe.write_result("notes/result-status.json", tag="status", verdict="INCONCLUSIVE",
                   observed=str(r["status"]), controls=["baseline 404"],
                   artifacts=[r["evidence_record"]], metrics={"status": r["status"]})
```
