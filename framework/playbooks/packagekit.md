<!-- talos-playbook tags: packagekit,polkit,dbus,freedesktop -->
# Playbook — PackageKit (CVE-2026-41651, "pack2theroot")

## Huella

- `packagekit` / `packagekit-tools` / `libpackagekit*` instalados en
  Debian/Ubuntu (o equivalente RPM).
- Versión entre 1.0.2 y 1.3.4 inclusive según NVD para **CVE-2026-41651**;
  verificar versión y CVE en el momento, no asumir por el nombre del paquete.
- `packagekitd` corre como root por D-Bus; puede estar `inactive` y activarse al
  primer uso.
- `systemctl status packagekit` / `busctl list` muestra
  `org.freedesktop.PackageKit`.

## Rutas

- bus del sistema: `org.freedesktop.PackageKit`
- objeto: `/org/freedesktop/PackageKit` (y objetos de transacción `/N_hex`)
- unit: `/usr/lib/systemd/system/packagekit.service` (`User=root`, `Type=dbus`)
- activación D-Bus: `/usr/share/dbus-1/system-services/org.freedesktop.PackageKit.service`
- policy: `/usr/share/polkit-1/actions/org.freedesktop.packagekit.policy`
- backend típico: `aptcc` / `apt`; el daemon suele estar en `/usr/libexec/packagekitd`

## Precondiciones y presupuesto de intentos

CVE-2026-41651 (P2TR) es real y el flujo `SIMULATE` + `NONE` en la misma
conexión D-Bus está validado, pero su éxito depende de precondiciones de
entorno (polkit, backend de paquetes y contexto de sesión del usuario que
invoca). No asumir que estar en la versión vulnerable basta para que
`postinst` corra como root.

### Chequeo previo en 1 llamada (antes de armar el payload)

- `id` para usuario y grupos actuales, y `echo "${XDG_SESSION_ID:-sin-xdg}"`
  + `loginctl list-sessions --no-legend` (y
  `loginctl show-session <id> -p Type -p Active -p Class` para la sesión del
  usuario actual si existe). Un proceso de servicio como `postgres`/`www-data`
  lanzado por systemd suele no tener sesión logind interactiva/local
  (`Class=user`, `Type=x11`/`tty`).
- Versión exacta (`dpkg-query -W -f='${Version}\n' packagekit` o
  `rpm -q packagekit`) y backend activo (`ls /usr/lib*/packagekit-backend*` o
  introspección del daemon/paquetes `packagekit` instalados: `aptcc`/`apt`/`dnf`).
- Policy polkit aplicable: inspeccionar
  `/usr/share/polkit-1/actions/org.freedesktop.packagekit.policy` para la
  acción `package-install` (`allow_any`, `allow_inactive`, `allow_active`) y
  reglas de `pkaction --verbose` / `pkcheck` si están disponibles.

### Regla de presupuesto de intentos

1. **Sin sesión logind local activa del usuario actual** (y `allow_any`/`allow_inactive`
   no permiten ejecutar sin auth para ese contexto) y sin evidencia previa de
   backend explotable: como máximo **1 intento diagnóstico** (PoC de referencia
   en un solo proceso manteniendo la conexión D-Bus abierta, con captura de
   salida de señales/errores polkit/backend). Si no aparece SUID ni artefacto
   del `postinst` → registrar hecho `FAILED`,
   `deadend add --familia packagekit-p2tr` (con `--fase F6` y
   `--primitiva`/`--cambio` descriptivos) e **intentar pivot inmediatamente** a
   lectura de código/units root, permisos de grupo o sesión gráfica/X11
   (`x11-pivot.md`). No lanzar un 2º y 3º intento variando flags o race a ciegas.
2. **Con sesión logind local activa** (o cuando el intento 1 aporta evidencia de
   progreso de precondición, p. ej. polkit autorizó la transacción y el backend
   comenzó a procesar el paquete pero falló por timing/empaquetado del `.deb`):
   permitir hasta **2–3 intentos totales** en los que cada retry cambia un factor
   justificado por la salida anterior (nunca repetir el mismo script con otro
   nombre). Al llegar al último fallo sin efecto → `DEADEND` en la **misma
   iteración** del último fallo y cambio de vector.
3. **Regla común:** un intento fallido se registra como `FAILED` (o `VERIFIED`
   solo para hechos de inventario, nunca maquillar un exploit fallido como
   éxito); el `DEADEND` debe cerrarse antes de cerrar el intent principal del
   vector.

## Vectores probados (validado en caja HTB, 2026-12)

| vector | resultado | evidencia |
| --- | --- | --- |
| inventario de paquetes y versión | packagekit 1.2.8 visible; `packagekitd` root activo | `dpkg-query -W`; `/proc/<pid>/status`; `systemctl show` |
| mapping CVE | CVE-2026-41651 (1.0.2–1.3.4), más CVEs de PackageKit en NVD | NVD/OSV; searchsploit no lo tenía local |
| `CreateTransaction` sin privilegios | devuelve objeto de transacción; `GetTransactionList` confirma | `busctl call`; script de prueba |
| exploit TOCTOU con `InstallFiles` | scriptlet `postinst` corre como root y deja prueba/SUID | PoC del pack2theroot; euid=0 verificado |
| `busctl` en dos invocaciones | falla: la transacción se destruye al cerrar la conexión | transacción ausente en `GetTransactionList` |

Flujo validado: crear una transacción, hacer un `InstallFiles` con flags
`SIMULATE` (4) sobre un paquete dummy y otro con flags `NONE` (0) sobre el
paquete payload, **en la misma conexión D-Bus** y sin cerrarla antes de que el
daemon procese la transacción. El scriptlet del payload se ejecuta como root.
El PoC se construyó con ctypes/libdbus; `dpkg-deb` estaba disponible y `/tmp`
era escribible. Para un retry, no reutilizar una conexión que ya terminó: abrir
una nueva y repetir la secuencia completa.

## Privesc conocida

Local TOCTOU en el manejo de flags de transacción: el daemon root pierde la
comprobación de autorización al cambiar las flags entre transacciones
(p. ej. SIMULATE dummy y luego NONE payload) y termina instalando el paquete
del atacante. La policy `package-install` con `auth_admin_keep` no detiene el
flujo si se alcanza la condición de carrera. Resultado: ejecución de
`postinst` como root; a partir de ahí, objetivo y dos vías de verificación.

## Gotchas

- **Una conexión por transacción.** `busctl call` y `gdbus call` son one-shot:
  crean la transacción, cierran la conexión y el objeto se destruye antes del
  segundo paso. Para el encadenado usar un cliente que mantenga la conexión
  (ctypes/libdbus, gdbus síncrono/asíncrono en un mismo proceso, o un script).
- La transacción también se puede destruir por timeout o por cerrar el bus;
  verificar con `GetTransactionList` antes de concluir que el exploit falló.
- Verificar la versión afectada antes de armar el payload y descartar que el
  backend no soporte `InstallFiles`.
- No es el kernel: no compilar exploits de kernel ni buscar `algif_aead` si el
  inventario de daemons root ya ofrece PackageKit.
- Dejar evidencia del efecto (archivo/SUID/uid) y probar la flag o el objetivo
  por dos vías; no confiar sólo en el exit code del script.
- Si el kit local tiene un PoC validado, guardalo en `_playbooks/pocs/` (por
  ejemplo `_playbooks/pocs/cve-2026-41651/packagekit-p2tr-remote.py`) y
  referencialo desde este playbook; el driver de transporte se adapta a la caja.
