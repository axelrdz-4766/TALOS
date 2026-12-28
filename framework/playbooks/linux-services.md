<!-- talos-playbook tags: privesc,systemd,sudo,suid,service -->
# Playbook — inventario de servicios root y D-Bus (F6)

## Huella

- Linux con systemd y/o D-Bus, dentro de una sesión de usuario no privilegiado
  (foothold o shell limitada).
- `packagekit`, `aptdaemon`, `udisks2`, `fwupd`, `NetworkManager`, `polkit`,
  `snapd` o cualquier daemon root con una API local.
- Hay un socket root en `/run` o una interfaz D-Bus que no aparece en el
  tablero clásico de SUID/cron/sudo/kernel.

## Comando

El script vive en el repo, no en el target. Copiá `tools/f6-inventory` al
target (upload/PTY) y ejecutalo con el usuario del foothold:

```bash
sh f6-inventory
```

Por defecto escribe `notes/f6-inventory-<fecha>.txt` en el target y acepta una
ruta. Traé la salida a `notes/f6-inventory-<fecha>.txt` en la campaña local
(copiando el archivo o por el canal de PTY). El script no invoca métodos
D-Bus, no instala ni reinicia nada; si falta una herramienta lo marca como
“no disponible”.

## Qué revisar

1. **Paquetes y versiones:** lista completa, no sólo los sospechosos. Mapear
   con NVD/OSV/searchsploit antes de concluir que no hay vector local.
2. **Procesos y units root:** `ps`, `systemctl list-units`, `list-sockets`;
   distinguir daemons del sistema de procesos de usuario.
3. **D-Bus:** `busctl list` + archivos de
   `/usr/share/dbus-1/system-services`; mapear nombres a procesos/units root.
4. **Polkit:** `pkaction --verbose` y policies de
   `/usr/share/polkit-1/actions`; buscar acciones `allow_active`/`auth_admin`.
5. **Gestores de paquetes:** PackageKit/aptdaemon/snapd/fwupd; ver
   `_playbooks/packagekit.md` si aplica. Priorizar un daemon root con API local
   sobre un kernel exploit condicionado a un módulo ausente.
6. **Sockets root:** `/run`, `/proc/net/unix`, `ss -xlpn`.

## Segunda pasada: procesos periódicos, argv y scripts root

- Un `ps` único no alcanza para un timer (`Type=oneshot` cada 1-2 min). Muestrear
  `/proc/*/cmdline` durante la ventana:
  `tools/argv-secret --seconds 140 --interval 0.02` (stdout redactado, argv
  crudo en fichero 0600).
- Si un unit root ejecuta un intérprete/CLI con `--password`/`-p`, la
  credencial queda en argv (CWE-214). Probarla después contra el servicio que
  corresponda, sin volver a exponerla en el log.
- Revisar `ExecStart`, `WorkingDirectory` y permisos de los scripts que invoca
  un unit root: un formatter/script en un directorio escribible por el usuario
  del servicio suele ser la escalada real, antes que SUID o kernel.

## Registro obligatorio

Registrá un hecho VERIFIED:

```text
ROOTSVC: packages=<n> units=<n> dbus=<n>; inventario root/D-Bus
```

con el artefacto `notes/f6-inventory-<fecha>.txt`. El gate `root_svc_gate.py`
exige `ROOTSVC:` con paquetes, units y D-Bus declarados, y un artefacto que
contenga las secciones `== F6 INVENTORY ==`, `== PACKAGES ==`,
`== SYSTEMD ==` y `== DBUS ==`. No exige encontrar PackageKit ni un CVE
concreto: exige haber visto el inventario.

## No hacer

- No ejecutes `busctl call`, `systemctl start/stop`, `apt/dnf install` ni
  métodos D-Bus que cambien estado en el inventario.
- No saltes a kernel/apport antes de revisar daemons root con API.
- No cierres F6 ni pases a F7 sin el hecho `ROOTSVC:` y su artefacto.
