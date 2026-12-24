#!/usr/bin/env bash
# Compatibilidad: la implementación canónica es tools/edge-probe (Python).
set -uo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$DIR/edge-probe" "$@"
