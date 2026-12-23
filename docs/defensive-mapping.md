# Lectura defensiva

Cada cadena de las campañas tiene una contraparte detectable. Esta tabla es un
ejercicio de traducción (no una lista exhaustiva) para conectar el trabajo
ofensivo con telemetría y controles.

| Técnica observada | Señal/telemetría a buscar |
| --- | --- |
| SQLi en endpoint AJAX de administración | 500 con errores SQL, payloads en logs de aplicación; WAF; revisar `ajax.php` y parámetros no esperados |
| INSERT en tabla de cron/tareas desde la app | cambios en `cron_jobs` sin deploy, nuevos archivos en docroot, ejecución de webshell desde el servidor web |
| incron/dahdi: config escribible por servicio | auditd/`execve` de init por root, archivos SUID nuevos, cambios en `/etc/dahdi` y `/etc/incron.d` |
| job-name LPD sin sanitizar | `Popen` de shell desde el servicio de impresión; procesos hijos inusuales de `lp`; picos de conexiones a 1515 |
| escape de sandbox PJL / FSDOWNLOAD | escrituras fuera del spool, `authorized_keys` modificado, FD pasados por socket Unix (`SCM_RIGHTS`) |
| fallo de auth SSH con reintento | ráfagas de intentos fallidos seguidos de éxito en el mismo transporte; comparar `auth.log` con el patrón de cliente |
| credenciales en `logins.json` de Firefox | acceso a perfiles de navegador por procesos que no son el navegador |
| Docker API expuesta + `/containers/<id>/archive` | llamadas a la API desde hosts no gestionados; escritura de tar en `workspace`; contenedores con mounts inusuales |
| xz/static plant + trigger tar | hash de binarios nuevos en `PATH` del contenedor; procesos hijos de `tar`/`xz` creados desde la API |
| escape de kiosco (Edge/Ctrl+O) | procesos `cmd.exe`/`powershell` hijos de un navegador; eventos de dialogo de archivo en sesión RDP restringida |
| MySQL UDF en `plugin_dir` escribible | creación de DLL en `plugin_dir`; `CREATE FUNCTION ... SONAME`; `sys_eval` en logs |
| API de invitación/registro con ROT13/base64 | volumen de registros y generación de invites; código en query/body |
| broken access control (`is_admin`) | cambios de rol desde cuentas no admin; `PUT` a settings con campos privilegiados |
| CVE-2023-0386 OverlayFS | namespaces de usuario no privilegiados + montajes overlay + `setuid`; kernel desactualizado; EDR en `unshare`/`clone` |
| robo de credenciales del SO/archivos | accesos a `.env`, `ProgramData`, `refresh-dates.bat`, bash history; correlación con logins posteriores |
| flags/secretos en logs o capturas | DLP en logs, revisión de pcap, metadatos de capturas; OCR/hex como prueba doble (lado ofensivo) |

## Controles que habrían frenado cada fase

- **Scope y allowlist de red:** el laboratorio debe aislar el target; en real, el
  agente no debe poder salir del rango autorizado (el validador avisa, la red
  aísla).
- **Gates humanos:** toda acción destructiva o de escritura requiere aprobación
  con alcance y rollback.
- **Evidencia inmutable:** hashes de artefactos y registro de comandos; sin
  artefacto no hay VERIFIED.
- **Doble señal:** éxito por efecto + segunda señal ortogonal cuando hay
  ambigüedad (evita falsos positivos de OCR/HTTP).

La misma disciplina que evita que el agente se mienta a sí mismo sirve para
diseñar detección: si una acción no deja huella verificable, probablemente no
ocurrió; si la deja, se puede detectar.
