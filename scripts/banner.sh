#!/usr/bin/env bash
# banner.sh — banner ASCII/ANSI compartido por talos y run.sh.
# Se imprime solo en terminal (o si se fuerza), nunca en --tui ni en logs.

talos_banner() {
  local force="${1:-0}"
  if [ "$force" != "1" ] && [ ! -t 1 ]; then
    return 0
  fi
  local cyan="" dim="" reset=""
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    cyan=$'\033[1;36m'
    dim=$'\033[2;36m'
    reset=$'\033[0m'
  fi
  printf '%s' "$cyan"
  cat <<'ART'
  ████████╗ █████╗ ██╗      ██████╗ ███████╗
  ╚══██╔══╝██╔══██╗██║     ██╔═══██╗██╔════╝
     ██║   ███████║██║     ██║   ██║███████╗
     ██║   ██╔══██║██║     ██║   ██║╚════██║
     ██║   ██║  ██║███████╗╚██████╔╝███████║
     ╚═╝   ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚══════╝
ART
  printf '%s\n' "$reset"
  printf '%s  autonomous pentest harness  ·  lab only%s\n\n' "$dim" "$reset"
}
