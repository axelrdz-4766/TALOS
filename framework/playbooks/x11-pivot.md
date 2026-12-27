# Playbook — Pivot por servidor X11 local sin autenticación
<!-- talos-playbook tags: x11,xauth,openbox,desktop,xwindow -->

Patrón genérico de laboratorio Linux: un usuario de servicio (base de datos, web o similar, sin shell interactivo) alcanza el display X11 local abierto de otro usuario con más privilegios o grupos. Material validado en caja HTB en 2026-12; usar los placeholders `<...>` como guía, no como pasos fijos de una sola caja.

## Huella

- Sockets locales `/tmp/.X11-unix/X*` presentes y con permisos `777` (`ls -l /tmp/.X11-unix`), además de variables `DISPLAY` en procesos de sesión.
- `ps -eo user,pid,args | grep -Ei 'Xorg|xinit|openbox|xfce|gnome|kiosk|firefox'` para ubicar el display y el usuario dueño de la sesión.
- Prueba de conexión sin cookie: `DISPLAY=:0 XAUTHORITY= xdpyinfo` (o `xwininfo -root -tree`) devuelve *setup reply success* / lista de ventanas. Un `-nolisten tcp` en Xorg solo bloquea TCP; no cierra el socket Unix local.
- `id <usuario>` y `getent group <grupo>` para conocer grupos del dueño de la sesión y si puede escribir archivos consumidos por root.
- Verificar binarios/helpers con `command -v` (`xterm`, `x-terminal-emulator`, `lxterm`, `urxvt`, `xdotool`, `wmctrl`, `python3` con `ctypes` y `libX11`/`libXtst`) antes de asumir que existen.

## Rutas

- `/tmp/.X11-unix/X<n>` y `DISPLAY=:<n>` (la sesión suele estar en `:0` o `:1`).
- `~<usuario>/.config/openbox/menu.xml` (o menú equivalente del WM) si es legible: da la etiqueta exacta del ítem de terminal y su comando real.
- Configuraciones de autostart/kiosko del usuario (`~/.config/autostart/`, `~/.xsession`, `~/.xinitrc`, `~/.bashrc`) para entender qué procesos y ventanas mantiene abiertos.
- Binarios de terminal candidatos: `xterm`, `x-terminal-emulator`, `lxterm`, `urxvt`; probar su ejecución desde el display sin auth antes de depender de uno.
- Librerías para clientes X11 vía `ctypes`: `libX11.so.6`, `libXtst.so.6` (XTEST para teclado/ratón) y `libXmu`/EWMH según el WM; si no hay `xdotool`/`wmctrl`, el script con `ctypes` es la vía.

## Vectores probados (validado en caja HTB, 2026-12)

| vector | resultado | evidencia |
| --- | --- | --- |
| conexión X11 sin auth desde usuario de servicio | *setup reply success* y acceso a ventanas del servidor | salida del script de setup X11 en `notes/` |
| lectura de `menu.xml` de Openbox y procesos de sesión | identifica WM, usuario dueño y comando real de terminal | `notes/` con `ps`, `menu.xml` y `command -v` |
| iconizar ventana fullscreen y abrir root-menu de Openbox | menú visible sobre el escritorio raíz | captura/script en `notes/` |
| clic/tecleo con XTEST sobre el ítem de terminal | terminal ejecutándose con el `uid` del usuario de la sesión | `id` impreso en la terminal o archivo de salida |
| inyección de comando largo vía base64 a `.py` y ejecución | ejecución fiable sin corrupción de stdin; permite payload con comillas | archivo de salida y `id`/`euid` observado |

## Privesc conocida

1. Identificar el trigger root que lee un archivo o variable de entorno: `systemctl list-unit-files`/`list-units` de tipo `.path`/`.timer`, `systemctl cat` de units custom y lectura de `ExecStart`/scripts.
2. Leer el script root buscando `eval`, expansión sin validar, concatenación shell o parseo de datos controlables.
3. Determinar dueño/grupo/permisos del archivo de entrada (`ls -l`, `ls -ld`, `namei -l`) y si el usuario actual o el usuario de la sesión X11 (del grupo escritor) puede modificarlo.
4. Payload que deje prueba de efecto independiente: por ejemplo copiar bash a `/tmp/<app-suid>`, `chown root:root`, `chmod 4755` (en ese orden), y verificar con `stat -c '%A %U:%G' /tmp/<app-suid>` y `/tmp/<app-suid> -p -c id`; registrar el efecto como hecho con `PROOF:` y cerrar según `close_check.py`.

## Gotchas

- **stdin compartido (`python3 -` prohibido dentro de shell/PTY):** al lanzar `sh -c "python3 - ..."` o teclear en una terminal interactiva, el shell y `python3 -` leen del mismo stdin y python consume líneas del script o del comando siguiente. Solución validada: codificar el script en base64 en una línea (`python3 -c "import base64; open('/tmp/<script>.py','wb').write(base64.b64decode('<BASE64>'))"`) y ejecutarlo como `python3 /tmp/<script>.py arg1 arg2`, o transferirlo por RCE previo con argumentos; nunca leer código por stdin en esos contextos.
- **`translate_coords` y coordenadas:** `XTranslateCoordinates(display, w, root, x, y, &rx, &ry, &child)` convierte un punto relativo a `w` en coordenadas de `root`; invertir `w` y `root` da offsets equivocados. Obtener geometría con `xwininfo -root -tree`, trabajar con coordenadas raíz absolutas (`rx, ry`) y comprobar antes del clic XTEST; iconificar/ocultar antes la ventana fullscreen que tapa el escritorio.
- **`chown` limpia `chmod 4755`:** en Linux, `chown` sobre un ejecutable elimina los bits set-user-ID/set-group-ID. Orden correcto validado: `rm -f /tmp/<suid> && cp /bin/bash /tmp/<suid> && chown root:root /tmp/<suid> && chmod 4755 /tmp/<suid>`. Verificación independiente obligatoria: `stat -c '%A %U:%G' /tmp/<suid>` debe mostrar `-rwsr-xr-x root:root` y `/tmp/<suid> -p -c id` debe mostrar `euid=0`; sin `-p` bash puede dropear privilegios.
- **Fullscreen y menú Openbox:** un kiosko o navegador fullscreen puede quedar por encima del root-menu; iconificar primero (`XIconifyWindow` sobre la ventana toplevel o mensaje EWMH `_NET_WM_STATE`/`_NET_ACTIVE_WINDOW` a root según el WM) y hacer clic en el fondo del escritorio raíz sin ventana encima. Si las coordenadas del menú varían, preferir atajos de teclado del WM o navegar el menú leído de `menu.xml`.
- **Espera y re-disparo del trigger `.path`:** `systemd.path` con `PathModified=` reacciona a eventos de modificación/cierre de escritura. Escribir primero en un temporal y luego renombrarlo sobre el archivo real para generar un evento limpio, y hacer polling acotado (hasta ~20–30 s, cada 1 s) esperando el binario SUID o artefacto esperado; no reescribir en bucle rápido que pueda solapar la lectura del oneshot. Si falla la sintaxis del payload, corregir y reescribir asegurando cambio real de contenido/mtime.
