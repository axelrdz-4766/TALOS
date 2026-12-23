#!/usr/bin/env bash
# Verifica los MANIFEST.sha256 de evidence/.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
found=0
for manifest in evidence/*/MANIFEST.sha256; do
  [ -f "$manifest" ] || continue
  found=1
  dir=$(dirname "$manifest")
  echo "== $dir"
  (cd "$dir" && sha256sum -c MANIFEST.sha256) || fail=1
done

if [ "$found" -eq 0 ]; then
  echo "no se encontraron manifiestos en evidence/" >&2
  exit 1
fi
if [ "$fail" -ne 0 ]; then
  echo "verify-evidence: FALLO" >&2
  exit 1
fi
echo "verify-evidence: OK"
