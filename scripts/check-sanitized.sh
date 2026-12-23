#!/usr/bin/env bash
# Falla si el repo contiene algo que no debería publicarse.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
check() {
  local label="$1" pattern="$2"
  local out
  out=$(grep -RInE \
    --exclude-dir=.git --exclude-dir=campaigns --exclude-dir=.venv \
    --exclude=check-sanitized.sh --exclude=MANIFEST.sha256 --exclude=harness.env \
    --exclude='*.map' "$pattern" . 2>/dev/null || true)
  if [ -n "$out" ]; then
    echo "POSIBLE FUGA [$label]:" >&2
    printf '%s\n' "$out" | head -30 >&2
    fail=1
  fi
}

# Flags/hashes de 32+ hex (32-bit boundary no matchea 64 hex completos).
check "hex32" '\b[0-9a-fA-F]{32}\b'
check "clave privada" 'BEGIN [A-Z ]*PRIVATE KEY'
check "IP 10.x" '\b10\.(129|10)\.[0-9]{1,3}\.[0-9]{1,3}\b'
check "host .htb" '[A-Za-z0-9_-]+\.htb\b'
check "ruta personal" '/home/[A-Za-z0-9_-]+'
check "JWT" '\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'
check "API key" '\bsk-[A-Za-z0-9_-]{16,}'
check "bcrypt" '\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}'
# Password literal: se busca en forma case-insensitive más abajo.
if [ "$fail" -eq 0 ]; then
  # Caso case-insensitive separado (grep -E de GNU soporta (?i) solo con -P; usar -i).
  out=$(grep -RInE --exclude-dir=.git --exclude-dir=campaigns --exclude-dir=.venv \
    --exclude=check-sanitized.sh --exclude=MANIFEST.sha256 --exclude=harness.env --exclude='*.map' \
    -i '(password|passwd|pwd)[=:][[:space:]]*[A-Za-z0-9!@#$%^&*()+_-]{6,}' . 2>/dev/null || true)
  if [ -n "$out" ]; then
    echo "POSIBLE FUGA [password literal]:" >&2
    printf '%s\n' "$out" | head -30 >&2
    fail=1
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "check-sanitized: FALLO" >&2
  exit 1
fi
echo "check-sanitized: OK"
