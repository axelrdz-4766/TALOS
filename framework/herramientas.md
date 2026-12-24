# herramientas.md — stack del laboratorio

Inventario de referencia del entorno ofensivo. No incluye rutas personales ni
binarios de terceros; cada analista instala lo que su distribución permita.

## Requisitos del harness
- `pi` (pi-coding-agent), con un proveedor de modelos configurado.
- `python3` (solo stdlib) para el validador, el runner y los reportes.
- `bash`, `git`, `grep`, `awk`, `sed`.

## Stack ofensivo sugerido
| Área | Herramientas |
| --- | --- |
| Red / recon | `nmap`, `masscan`, `rustscan`, `curl`, `dig` |
| Web | `ffuf`, `feroxbuster`, `gobuster`, `httpx`, `nuclei`, `sqlmap` |
| SMB / AD | `nxc` (NetExec), `impacket-*`, `kerbrute`, `smbclient`, `rpcclient`, `ldapsearch` |
| Shells / túneles | `nc`/`ncat`, `socat`, `chisel`, `ligolo-ng`, `ssh`, `sshpass`, `proxychains4`, `pwncat-cs` |
| Windows remoto | `evil-winrm`, `xfreerdp3`/`rdesktop` (+ `Xvfb`, `xdotool`, `xclip`, `scrot`), `mingw-w64` |
| Privesc / hashes | `hashcat`, `john`, `searchsploit` |
| Análisis | `strings`, `readelf`, `objdump`, `gdb`, `jadx`, `jdb` |

Los scripts propios del repo viven en `tools/` (recon rápido, kit de
recolección, `rdp-type`, `probe-egress.ps1`, `binder.py`/`bcli.py`,
`ssh-retry`). Wordlists: variable `WORDLISTS` (por defecto
`~/wordlists/seclists`).

`tools/edge-probe.sh <base-url> [--timeout S]` prueba la lista curada de
endpoints de estado/control-plane (incluye `/status`, `/nginx_status`,
`/server-status`, `/metrics`, `/health`, `/api/version`, etc.) y marca
`OUTLIER` contra una ruta desconocida usada como línea base. Para un SSRF,
adaptar el bucle del playbook `_playbooks/edge-control-plane.md` al endpoint y
al campo JSON del fetch interno.

`tools/ws-pty.py` es un cliente WebSocket PTY reutilizable (stdlib, sin
dependencias). Hace el handshake con SNI/Host, desactiva eco con `stty -echo`,
ejecuta comandos con sentinel único y sube archivos en base64 con verificación
MD5. Ejemplo:

```bash
python3 "$TALOS_ROOT/tools/ws-pty.py" --host <IP> --sni <vhost> \
  --path /terminal/ws --cmd 'id' --cmd 'uname -a' \
  --upload ./payload /tmp/payload
# si el endpoint es ws:// sin TLS: --plain --port 80
```

- D-Bus: los object paths y handles de una transacción pertenecen a la
  **conexión** que los creó. `busctl`/`gdbus` one-shot cierran al salir; para
  métodos dependientes de estado (p. ej. PackageKit `CreateTransaction` →
  `InstallFiles`) usar un cliente que conserve la misma conexión.

Para escribir el grafo sin romper tablas:

```bash
$TALOS_ROOT/scripts/campaign_state.py fact add --tag VERIFIED \
  --hecho "..." --artefacto logs/x --padre I-001
$TALOS_ROOT/scripts/campaign_state.py intent add --sources F-001 \
  --accion "..." --cmd "..." --effect "..." --gate no --alineacion "..." \
  --familia "ssrf-loopback-scan"
$TALOS_ROOT/scripts/campaign_state.py intent done I-001
$TALOS_ROOT/scripts/campaign_state.py deadend add --primitiva "..." \
  --motivo "..." --fase F4 --cambio "..." --familia "ssrf-loopback-scan"
```

## Exploits y búsqueda de PoCs
- `searchsploit` (Exploit-DB local): `searchsploit <producto>`, `--cve <CVE>`,
  `-j <ID>` para obtener la ruta exacta en JSON, `-u` para actualizar la base.
  El guard bloquea `-p` (lanza xclip y puede colgar); usar `-j` o
  `exploit-fetch`.
- `tools/exploit-fetch` (alias local `exploit-fetch`): `search`, `get <ID>`
  (copia a `notes/exploits/` o descarga si no está local) y `update`.
- No hace falta `find /` para localizar exploits: la base vive en
  `/usr/share/exploitdb` y `searchsploit -j <ID>` devuelve la ruta exacta.

## Notas de instalación
- Python bajo PEP 668: `uv tool install` o `pipx`, nunca `pip` global.
- `ncat` no acepta `-e` como OpenBSD `nc`; para one-liners usar la variante
  que lo soporte o `socat`.
- `httpx` de ProjectDiscovery colisiona con el paquete Python homónimo;
  verificar el banner (`httpx -version`) antes de usarlo.
- JDWP se cubre con `jdb` + `jadx`/`jd-gui` para análisis estático.
- Impacket de Arch puede no publicar entrypoints `impacket-*`; crear symlinks
  en un directorio del `PATH` si faltan.
- Playbooks validados en `_playbooks/` (`freepbx.md`, `printer-stack.md`, `edge-control-plane.md`, `packagekit.md`, `marimo.md`).
