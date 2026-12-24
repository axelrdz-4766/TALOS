#!/usr/bin/env bash
# review.sh — arma un contexto compacto para revisar una campaña después de correrla.
# uso: review.sh <campaña-o-slug> [--print]
# Genera logs/review-context-<timestamp>.md dentro de la caja.
set -uo pipefail
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [ -f "$REPO_ROOT/harness.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$REPO_ROOT/harness.env"
  set +a
fi
CAMPAIGNS_DIR="${CAMPAIGNS_DIR:-$REPO_ROOT/campaigns}"

if [ $# -lt 1 ]; then
  echo "uso: review.sh <campaña-o-slug> [--print]" >&2
  exit 1
fi
ARG="$1"
if [ -d "$ARG" ]; then
  campaign=$(realpath "$ARG")
elif [ -d "$CAMPAIGNS_DIR/$ARG" ]; then
  campaign=$(realpath "$CAMPAIGNS_DIR/$ARG")
else
  echo "no existe la campaña '$ARG'" >&2
  exit 1
fi
PRINT=0
[ "${2:-}" = "--print" ] && PRINT=1

python3 "$REPO_ROOT/scripts/analyze.py" "$campaign" >/dev/null || true
stamp=$(date +%Y%m%d-%H%M%S)
out="$campaign/logs/review-context-$stamp.md"
{
  echo "# Review context — $(basename "$campaign")"
  echo
  echo "Generado: $(date -Is)"
  echo "Caja: $campaign"
  echo
  echo "## STATE.md"
  echo '```'
  cat "$campaign/STATE.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## ANALYSIS.md"
  echo '```markdown'
  cat "$campaign/ANALYSIS.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## Resumen de cobertura"
  echo '```'
  python3 "$REPO_ROOT/scripts/recon_gate.py" "$campaign" --summary 2>/dev/null || true
  echo '```'
  echo
  echo "## ASSETS.md"
  echo '```markdown'
  cat "$campaign/ASSETS.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## HYPOTHESES.md"
  echo '```markdown'
  cat "$campaign/HYPOTHESES.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## FACTS.md"
  echo '```'
  cat "$campaign/FACTS.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## INTENTS.md"
  echo '```'
  cat "$campaign/INTENTS.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## DEADENDS.md"
  echo '```'
  cat "$campaign/DEADENDS.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## metrics.md"
  echo '```'
  cat "$campaign/metrics.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## POSTMORTEM.md"
  echo '```markdown'
  cat "$campaign/POSTMORTEM.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## RUNMETA.md"
  echo '```'
  cat "$campaign/RUNMETA.md" 2>/dev/null || true
  echo '```'
  echo
  echo "## Último loop log (tail 120)"
  last=$(ls -1t "$campaign"/logs/loop-*.log 2>/dev/null | head -1 || true)
  if [ -n "$last" ]; then
    echo '```'
    tail -120 "$last"
    echo '```'
  else
    echo "(sin loop log)"
  fi
  echo
  echo "## Raw Pi logs"
  ls -1 "$campaign"/logs/pi-*.jsonl 2>/dev/null || echo "(ninguno)"
  echo
  echo "## Preguntas para el revisor"
  echo "- ¿Dónde se fue el tiempo y por qué?"
  echo "- ¿Qué intento o vector se repitió sin información nueva?"
  echo "- ¿Qué cambio concreto en AGENT.md / metodologia.md / playbook / tool / prompt debería mejorar la próxima caja?"
} >"$out"

echo "contexto de revisión: $out"
if [ "$PRINT" -eq 1 ]; then
  cat "$out"
fi
