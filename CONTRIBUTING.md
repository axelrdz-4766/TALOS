# Contributing

Issues and pull requests are welcome. Keep changes focused and reviewable.

## Checks

Run `make check` before opening a PR. It executes:

- `tests/` (stdlib `unittest`, no network);
- `bash -n` and `shellcheck` over the scripts;
- `scripts/check-sanitized.sh` over the repository;
- `scripts/verify-evidence.sh` over `evidence/`.

## Rules for evidence

- Never commit flags, credentials, private keys, tokens, target IPs or machine
  names while the machines are active.
- Evidence must be generated with `scripts/export_evidence.py` and reviewed.
- Do not fabricate facts, timings or artifact paths. If a record was lost, mark
  it as missing instead of inventing it.

## Rules for the protocol

- One OPEN intent at a time.
- An OPEN intent needs `sources`, `cmd`, `effect` and `gate`.
- New fields or checks must update `framework/metodologia.md`,
  `docs/schema.md` and the validator tests together.

## Style

- Spanish or English in docs is fine; keep one language per file.
- Shell scripts: `set -uo pipefail`, quote variables.
- Python: stdlib only, format with `ruff` if available.
