#!/usr/bin/env bash
# recon-fast.sh — superficie TCP inicial, sin barridos ciegos.
#
# uso: recon-fast.sh <IP> [--top N] [--full --rate PPS]
#   --top N       top de puertos comunes (default 1000)
#   --full        escaneo -p- explícito; exige --rate y no corre en background
#   --rate PPS    --min-rate para --full (medí una muestra antes de usarlo)
#
# Guarda notes/nmap-top<N>.txt/.xml (y notes/nmap-full.* con --full) y
# logs/recon-fast-<fecha>.log. No hace -sV, HTTP, banners ni búsqueda de exploits:
# eso es R2/R3 del playbook _playbooks/recon.md.
set -uo pipefail

usage() {
  cat <<'USAGE'
uso: recon-fast.sh <IP> [--top N] [--full --rate PPS]

  --top N       top de puertos comunes (default 1000)
  --full        escaneo -p- explícito; exige --rate (min-rate) y corre en foreground
  --rate PPS    min-rate para --full; medí una muestra antes de lanzarlo
  -h, --help    esta ayuda

El script sólo deja la superficie TCP y los artefactos. El fingerprint de
servicios, la web, la topología y la cola de hipótesis son pasos R2–R5 del
playbook _playbooks/recon.md.
USAGE
}

IP="${1:-}"
case "$IP" in
  ''|-h|--help)
    usage
    [ -n "$IP" ] && exit 0 || exit 2
    ;;
  -*)
    echo "ERROR: IP inválida '$IP'" >&2
    usage >&2
    exit 2
    ;;
esac
shift

TOP=1000
FULL=0
RATE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --top)
      [ $# -ge 2 ] || { echo "falta valor para --top" >&2; exit 2; }
      TOP="$2"
      shift 2
      ;;
    --top=*)
      TOP="${1#*=}"
      shift
      ;;
    --full)
      FULL=1
      shift
      ;;
    --rate)
      [ $# -ge 2 ] || { echo "falta valor para --rate" >&2; exit 2; }
      RATE="$2"
      shift 2
      ;;
    --rate=*)
      RATE="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "opción desconocida: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$TOP" in
  ''|*[!0-9]*) echo "ERROR: --top debe ser un entero positivo" >&2; exit 2 ;;
esac
[ "$TOP" -gt 0 ] || { echo "ERROR: --top debe ser > 0" >&2; exit 2; }

if [ "$FULL" -eq 1 ]; then
  if [ -z "$RATE" ]; then
    echo "ERROR: --full exige --rate (medí una muestra con nmap antes de lanzar -p-)" >&2
    exit 2
  fi
  case "$RATE" in
    ''|*[!0-9]*) echo "ERROR: --rate debe ser un entero positivo" >&2; exit 2 ;;
  esac
  [ "$RATE" -gt 0 ] || { echo "ERROR: --rate debe ser > 0" >&2; exit 2; }
fi

LOGDIR="logs"
NOTES="notes"
mkdir -p "$LOGDIR" "$NOTES"
STAMP=$(date +%Y%m%d-%H%M%S)
LOG="$LOGDIR/recon-fast-$STAMP.log"
exec > >(tee -a "$LOG") 2>&1

TOP_TXT="$NOTES/nmap-top${TOP}.txt"
TOP_XML="$NOTES/nmap-top${TOP}.xml"
echo "[recon-fast] $(date -Is) IP=$IP top=$TOP full=$FULL rate=${RATE:-—}"
echo "[recon-fast] comando: nmap -Pn -T4 --top-ports $TOP -oN $TOP_TXT -oX $TOP_XML $IP"
nmap -Pn -T4 --top-ports "$TOP" -oN "$TOP_TXT" -oX "$TOP_XML" "$IP"
top_rc=$?
echo "[recon-fast] top-$TOP rc=$top_rc · artefactos: $TOP_TXT $TOP_XML"

open_ports=$(awk -F'/' '/^[0-9]+\/tcp[[:space:]]+open/ {print $1}' "$TOP_TXT" 2>/dev/null | paste -sd, -)
if [ -n "$open_ports" ]; then
  echo "[recon-fast] puertos abiertos top-$TOP: $open_ports"
  echo "[recon-fast] R2 sugerido: nmap -Pn -sV -p $open_ports $IP -oN $NOTES/nmap-services.txt"
else
  echo "[recon-fast] puertos abiertos top-$TOP: ninguno"
fi

final_rc=$top_rc
if [ "$FULL" -eq 1 ] && [ "$top_rc" -eq 0 ]; then
  echo "[recon-fast] $(date -Is) --full explícito con min-rate=$RATE (foreground, sin background)"
  echo "[recon-fast] comando: nmap -Pn -T4 -p- --min-rate $RATE -oN $NOTES/nmap-full.txt -oX $NOTES/nmap-full.xml $IP"
  nmap -Pn -T4 -p- --min-rate "$RATE" -oN "$NOTES/nmap-full.txt" -oX "$NOTES/nmap-full.xml" "$IP"
  final_rc=$?
  echo "[recon-fast] full rc=$final_rc · artefactos: $NOTES/nmap-full.txt $NOTES/nmap-full.xml"
elif [ "$FULL" -eq 1 ]; then
  echo "[recon-fast] no se ejecuta --full: el top-$TOP falló (rc=$top_rc)"
else
  echo "[recon-fast] --full NO ejecutado (opt-in; no se lanza -p- automáticamente)"
fi
echo "[recon-fast] log: $LOG"
exit "$final_rc"
