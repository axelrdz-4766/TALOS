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

# Asignaciones literales de credenciales tipo VARIABLE_API_KEY=valor (24+ chars).
# Se usa python3 cuando está disponible; si falta, se mantienen los checks grep.
if command -v python3 >/dev/null 2>&1; then
  if ! python3 - <<'PY'
import os
import re
import subprocess
import sys

SKIP = {"scripts/check-sanitized.sh", "harness.env", "MANIFEST.sha256"}
SKIP_PREFIXES = ("evidence/",)
PATTERN = re.compile(
    r"""(?<![A-Za-z0-9_"'\[])(?:export\s+)?[A-Z][A-Z0-9_]*(?:API_KEY|API_TOKEN|SECRET_KEY|AUTH_TOKEN)\s*=\s*['"]?([A-Za-z0-9][A-Za-z0-9_-]{19,})['"]?\s*(?:#.*)?$"""
)
DISCARD_MARKERS = ("placeholder", "dummy", "example", "redact")


def list_files():
    if os.path.isdir(".git"):
        try:
            proc = subprocess.run(
                ["git", "ls-files"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                return [line for line in proc.stdout.splitlines() if line]
        except (OSError, subprocess.SubprocessError):
            pass
    found = []
    for root, dirs, files in os.walk("."):
        dirs[:] = [
            d for d in dirs if d not in {".git", "__pycache__", ".venv", "campaigns"}
        ]
        for name in files:
            found.append(os.path.relpath(os.path.join(root, name), "."))
    return found


def skipped(path):
    norm = path.replace(os.sep, "/")
    return norm in SKIP or norm.startswith(SKIP_PREFIXES)


findings = 0
for path in sorted(list_files()):
    if skipped(path) or not os.path.isfile(path):
        continue
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            lines = handle.read().splitlines()
    except OSError:
        continue
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        match = PATTERN.search(line.strip())
        if not match:
            continue
        value = match.group(1).lower()
        if any(marker in value for marker in DISCARD_MARKERS):
            continue
        print(
            f"POSIBLE FUGA [secret-assign-literal]: {path}:{number}: "
            "asignación literal de credencial (valor oculto)",
            file=sys.stderr,
        )
        findings += 1
sys.exit(1 if findings else 0)
PY
  then
    fail=1
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "check-sanitized: FALLO" >&2
  exit 1
fi
echo "check-sanitized: OK"
