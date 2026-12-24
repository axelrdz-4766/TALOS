#!/usr/bin/env bash
# edge-probe.sh — prueba endpoints de estado/control-plane contra una base HTTP.
#
# uso: edge-probe.sh <base-url> [--timeout segundos]
# La línea base es una ruta desconocida (no "/"), para distinguir un catch-all
# SPA de un endpoint real. Imprime un veredicto SAME/OUTLIER por ruta.
set -uo pipefail

BASE="${1:-}"
case "$BASE" in
  http://*|https://*) ;;
  *) echo "uso: $0 <base-url> [--timeout segundos]" >&2; exit 2 ;;
esac
shift
TIMEOUT="${EDGE_PROBE_TIMEOUT:-6}"
while [ $# -gt 0 ]; do
  case "$1" in
    --timeout)
      [ $# -ge 2 ] || { echo "falta valor para --timeout" >&2; exit 2; }
      TIMEOUT="$2"
      shift 2
      ;;
    -h|--help)
      echo "uso: $0 <base-url> [--timeout segundos]"
      exit 0
      ;;
    *)
      echo "opción desconocida: $1" >&2
      exit 2
      ;;
  esac
done

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl no está instalado" >&2
  exit 1
fi
case "$TIMEOUT" in
  ''|*[!0-9]*) echo "ERROR: timeout inválido '$TIMEOUT'" >&2; exit 2 ;;
esac

BASE="${BASE%/}"
TMP="$(mktemp -d)" || exit 1
trap 'rm -rf "$TMP"' EXIT

PATHS=(
  /status
  /nginx_status
  /server-status
  /server-info
  /metrics
  /health
  /healthz
  /ready
  /readiness
  /live
  /liveness
  /readyz
  /livez
  /version
  /info
  /debug
  /env
  /actuator
  /actuator/health
  /actuator/env
  /api/version
  /api/info
  /api/health
  /api/status
  /api/metrics
  /.well-known/security.txt
  /robots.txt
  /sitemap.xml
  /manifest.json
  /openapi.json
)

probe() {
  local url="$1" body="$2" headers="$3" out rc
  out="$(curl -sk --max-time "$TIMEOUT" -D "$headers" -o "$body" \
    -w '%{http_code}\t%{size_download}\t%{content_type}' "$url" 2>/dev/null)"
  rc=$?
  if [ "$rc" -ne 0 ] || [ -z "$out" ]; then
    printf '000\t0\t-'
  else
    printf '%s' "$out"
  fi
}

split_metric() {
  local metric="$1"
  IFS=$'\t' read -r MCODE MSIZE MTYPE <<<"$metric"
  [ -n "${MCODE:-}" ] || MCODE="000"
  [ -n "${MSIZE:-}" ] || MSIZE="0"
  [ -n "${MTYPE:-}" ] || MTYPE="-"
}

UNKNOWN="/.talos-$RANDOM-no-existe"
base_metric="$(probe "$BASE$UNKNOWN" "$TMP/base.body" "$TMP/base.hdr")"
split_metric "$base_metric"
BCODE="$MCODE"; BSIZE="$MSIZE"; BTYPE="$MTYPE"
root_metric="$(probe "$BASE/" "$TMP/root.body" "$TMP/root.hdr")"
split_metric "$root_metric"
RCODE="$MCODE"; RSIZE="$MSIZE"; RTYPE="$MTYPE"

printf '=== EDGE PROBE %s ===\n' "$BASE"
printf 'base desconocida %s -> %s %s %s\n' "$UNKNOWN" "$BCODE" "$BSIZE" "$BTYPE"
printf 'raiz %s/ -> %s %s %s\n' "$BASE" "$RCODE" "$RSIZE" "$RTYPE"
printf '%-28s %-4s %-8s %-26s %-8s %s\n' RUTA CODE BYTES TIPO VEREDICTO PREVIEW

for path in "${PATHS[@]}"; do
  metric="$(probe "$BASE$path" "$TMP/body" "$TMP/hdr")"
  split_metric "$metric"
  code="$MCODE"; size="$MSIZE"; ctype="$MTYPE"
  if [ "$code" = "000" ]; then
    verdict="ERROR"
  elif [ "$code" = "$BCODE" ] && [ "$size" = "$BSIZE" ] && [ "$ctype" = "$BTYPE" ]; then
    verdict="SAME"
  else
    verdict="OUTLIER"
  fi
  preview="$(LC_ALL=C head -c 160 "$TMP/body" 2>/dev/null | tr '\r\n\t' '   ')"
  printf '%-28s %-4s %-8s %-26s %-8s %s\n' "$path" "$code" "$size" "$ctype" "$verdict" "$preview"
done
printf '=== END EDGE PROBE ===\n'
