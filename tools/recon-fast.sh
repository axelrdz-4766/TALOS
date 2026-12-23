#!/usr/bin/env bash
# recon-fast.sh — arranque paralelo para una caja nueva (usar dentro de la carpeta del target)
# Uso: recon-fast.sh <IP> <vhost-opcional>
# Fase-velocidad: nmap top-1000 (foreground) + -p- en bg + banner/version + grep-version + searchsploit, todos superpuestos.
set -u
IP="${1:?IP requerida}"
VHOST="${2:-}"
LOGDIR="logs"; NOTES="notes"
mkdir -p "$LOGDIR" "$NOTES"
DATE=$(date +%F)
HV="-H Host: $VHOST"
SCHEME="https"

# 1) fast TCP top-1000 foreground
echo "[recon-fast] nmap top-1000 ($IP)"
nmap -sV --top-ports 1000 -T4 -Pn -oN "$NOTES/nmap-top1000.txt" "$IP" 2>&1 | tee -a "$LOGDIR/$DATE.log" &
NMAP_FAST_PID=$!

# 2) full -p- background
nohup nmap -p- --min-rate 3000 -T4 -Pn -oN "$NOTES/nmap-tcp-all.txt" "$IP" > "$LOGDIR/fullport.log" 2>&1 &
echo "[recon-fast] full-port bg PID: $!"

wait $NMAP_FAST_PID

# 3) HTTP(S) banner + versión (si 80/443 abiertos)
if grep -qE '(^|[[:space:]])80/tcp[^|]*open' "$NOTES/nmap-top1000.txt" || grep -qE '443/tcp[^|]*open' "$NOTES/nmap-top1000.txt"; then
  for port in 443 80; do
    (curl -sk -m 10 --resolve "${VHOST}:${port}:${IP}" "https://${VHOST}:${port}/" -o "/tmp/ban.$port" -D - \
      | grep -iE '^server:|^location:' | tee -a "$LOGDIR/$DATE.log") &
  done
  wait
  # grep versiones tipo producto/versión en HTML
  grep -ohE '(load_version|version)[=:/"'"'"' ]+[0-9]+\.[0-9][0-9.]*' /tmp/ban.443 /tmp/ban.80 2>/dev/null | sort -u | tee -a "$LOGDIR/$DATE.log"
fi

# 4) searchsploit del banner product name detectado en nmap
PROD=$(grep -oE '[0-9]+\.[0-9]+\.?[0-9]*[^)]*' "$NOTES/nmap-top1000.txt" | head -1)
SRVS=$(awk '/^[0-9]+\/tcp/ {print $NF}' "$NOTES/nmap-top1000.txt" | sort -u | tr '\n' ' ')
echo "[recon-fast] productos/protocolos: $SRVS"
for s in $SRVS; do
  case "$s" in ssh|http|https) ;; *) continue;; esac
done
if grep -qi apache "$NOTES/nmap-top1000.txt"; then
  APP=$(grep -oiE '(freepbx|wordpress|joomla|drupal|tomcat|jenkins|nextcloud|owncloud|gitlab|mantis|roundcube)[a-z]*' /tmp/ban.443 /tmp/ban.80 2>/dev/null | cut -d: -f2 | sort -u | head -1)
  [ -n "$APP" ] && { echo "[recon-fast] searchsploit: $APP"; searchsploit "$APP" 2>/dev/null | tee -a "$LOGDIR/$DATE.log"; }
fi

echo "[recon-fast] listo. Revisar notes/nmap-top1000.txt y el full-port en background."
