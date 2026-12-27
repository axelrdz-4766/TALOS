<!-- talos-playbook tags: marimo,notebook,python,jupyter -->
# Playbook — Marimo (notebook Python)

## Huella

- Aplicación Marimo; `/api/version` responde `0.20.x` (o la versión concreta),
  `/health` responde `healthy`, `manifest.json` y el login están presentes.
- **CVE-2026-39987** (NVD): antes de 0.23.0, el WebSocket `/terminal/ws` no
  valida autenticación y permite RCE/PTY pre-auth. Confirmar la versión y el
  aviso antes de usarlo.
- El servicio suele escuchar en loopback y estar detrás de un vhost; el puerto
  directo puede no estar publicado.

## Rutas

- `GET /api/version`, `GET /health`, `GET /healthz`, `GET /manifest.json`
- `GET /auth/login` (formulario), `POST /auth/login`
- `WS /terminal/ws` (el vector pre-auth; handshake `Upgrade: websocket`)
- `GET /mpl/...`, `GET /_static/...` y catch-all estático (poco interesantes
  frente al WebSocket)

## Vectores probados (validado en caja HTB, 2026-12)

| vector | resultado | evidencia |
| --- | --- | --- |
| fingerprint por SSRF/GET | versión 0.20.4; `/api/status` pide auth | respuesta HTTP |
| WS pre-auth por vhost | `101 Switching Protocols` y PTY de usuario no privilegiado | handshake + `id` |
| SSRF GET-only hacia `/terminal/ws` | 404/405: no reenvía `Upgrade`; no prueba que el WS sea inalcanzable | comparar con vhost directo |
| bypass de auth por query/path | sin efecto en `/api/status`; no perder tiempo si el WS pre-auth existe | 401/404 |
| matriz CAP en PTY | escritura en `/tmp` y home, python3, lectura de /proc | comandos y artefactos |

## Privesc conocida

La escalada no sale del propio Marimo: el proceso corre como el usuario del
servicio. Tras obtener el PTY, ejecutar P2 y el tablero de F6; priorizar
daemons root con D-Bus/API antes de kernel/apport. Un servicio como PackageKit
puede dar root desde un usuario no privilegiado.

## Gotchas

- El vhost se deriva del mapa del edge (`edge-control-plane.md`); un vhost
  aleatorio no se encuentra por diccionario. Probar SNI + `Host`, también en
  HTTP:80.
- Un SSRF que sólo hace GET no reenvía el `Upgrade`; no concluir que el
  WebSocket es inalcanzable sin probar el vhost externo.
- En el PTY usar `stty -echo` y un sentinel único; el eco desincroniza rondas.
  Subir archivos en base64 con verificación md5 por bloque.
- El token de acceso del proceso puede aparecer en `ps`/cmdline; es un
  hallazgo, no reemplaza al PTY pre-auth.
- Verificar la versión: la CVE se corrige en 0.23.0; no asumir que un 0.20.x
  de otro fork es idéntico.
