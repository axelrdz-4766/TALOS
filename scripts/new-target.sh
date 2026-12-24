#!/usr/bin/env bash
# new-target.sh — crea una caja nueva a partir de las plantillas del framework.
# uso: new-target.sh <IP> [nombre]
# env: CAMPAIGNS_DIR (default: <repo>/campaigns), AUTONOMY (default: low)
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FRAMEWORK="$REPO_ROOT/framework"
CAMPAIGNS_DIR="${CAMPAIGNS_DIR:-$REPO_ROOT/campaigns}"
CAMPAIGNS_DIR=$(realpath -m "$CAMPAIGNS_DIR")
AUTONOMY="${AUTONOMY:-low}"

IP="${1:-}"
NAME="${2:-}"
[ -n "$IP" ] || { echo "uso: new-target.sh <IP> [nombre]" >&2; exit 1; }

slug=$(printf '%s' "${NAME:-$IP}" | tr 'A-Z' 'a-z' | tr ' ' '-' | tr -cd 'a-z0-9._-')
[ -n "$slug" ] || { echo "slug inválido" >&2; exit 1; }
dir="$CAMPAIGNS_DIR/$slug"
if [ -e "$dir" ]; then
  echo "ya existe $dir (reanudar con run.sh <slug>)" >&2
  exit 3
fi

mkdir -p "$dir"/{loot,logs,notes}
cp -an "$FRAMEWORK/templates/." "$dir"/ 2>/dev/null || true

# Enlaces relativos al framework (portables si se mueve el repo/campañas).
link_rel() {
  local src="$1" name="$2"
  local rel
  rel=$(realpath --relative-to="$dir" "$src")
  ln -sfn "$rel" "$dir/$name"
}
# En un entorno privado, CAMPAIGNS_DIR puede tener su propio inventario de
# herramientas y playbooks (p. ej. ~/HTB/herramientas.md y ~/HTB/_playbooks).
# herramientas.md se enlaza tal cual; los playbooks se combinan: el privado
# sobrescribe por nombre y el repo aporta los que falten.
HERRAMIENTAS_SRC="$FRAMEWORK/herramientas.md"
[ -e "$CAMPAIGNS_DIR/herramientas.md" ] && HERRAMIENTAS_SRC="$CAMPAIGNS_DIR/herramientas.md"

link_rel "$FRAMEWORK/AGENT.md" "AGENT.md"
link_rel "$FRAMEWORK/metodologia.md" "metodologia.md"
link_rel "$HERRAMIENTAS_SRC" "herramientas.md"

mkdir -p "$dir/_playbooks"
if [ -d "$CAMPAIGNS_DIR/_playbooks" ]; then
  for f in "$CAMPAIGNS_DIR/_playbooks"/*; do
    [ -e "$f" ] || continue
    name=$(basename "$f")
    ln -sfn "$(realpath --relative-to="$dir/_playbooks" "$f")" "$dir/_playbooks/$name"
  done
fi
for f in "$FRAMEWORK/playbooks"/*; do
  [ -e "$f" ] || continue
  name=$(basename "$f")
  [ -e "$dir/_playbooks/$name" ] && continue
  ln -sfn "$(realpath --relative-to="$dir/_playbooks" "$f")" "$dir/_playbooks/$name"
done

FECHA=$(date -Is)
sed -i "s|{{IP}}|$IP|g; s|{{SLUG}}|$slug|g; s|{{FECHA}}|$FECHA|g; s|{{AUTONOMY}}|$AUTONOMY|g" \
  "$dir/TARGET.md" "$dir/OBJECTIVE.md" "$dir/STATE.md" "$dir/POSTMORTEM.md" "$dir/FACTS.md"

echo "LISTO $slug $IP AUTONOMY $AUTONOMY"
echo "carpeta: $dir"
