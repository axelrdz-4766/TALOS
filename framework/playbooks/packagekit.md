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
