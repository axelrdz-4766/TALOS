<!-- talos-playbook tags: control-plane,status,endpoint,nginx,proxy -->
# Playbook — edge HTTP y control-plane

## Huella

- Aplicación web detrás de nginx, HAProxy, Envoy, Traefik o un API gateway.
- Hay SSRF, fetch de URLs, proxy inverso o un backend al que el atacante no
  llega directo.
- Los vhosts no se pueden deducir del certificado (comodín) ni de una lista de
  subdominios, o la fuerza bruta devuelve siempre la misma respuesta.

## Rutas y endpoints

Probar contra la raíz del edge (`http://host:80`, `https://host:443`) y, si hay
SSRF, contra `127.0.0.1`, `127.1`, `localhost` y los backends conocidos:

- estado y upstreams: `/status`, `/nginx_status`, `/server-status`,
  `/server-info`, `/debug`, `/env`;
- salud y observabilidad: `/health`, `/healthz`, `/ready`, `/readiness`,
  `/live`, `/liveness`, `/readyz`, `/livez`, `/metrics`, `/actuator`,
  `/actuator/health`, `/actuator/env`;
- identidad: `/version`, `/info`, `/api/version`, `/api/info`, `/api/status`,
  `/api/health`, `/api/metrics`;
- metadatos: `/robots.txt`, `/sitemap.xml`, `/manifest.json`,
  `/.well-known/security.txt`, `/openapi.json`.

La lista anterior es un piso, no un techo: si una respuesta menciona un
servicio o vhost, sumalo y probalo.

## Procedimiento

1. **Línea base.** Pedir una ruta inventada (no sólo `/`) y guardar código,
   tamaño y `Content-Type`. Un catch-all SPA puede devolver 200 en todo; no
   confundir eso con un endpoint.
2. **Diferencial acotado.** Probar la lista con timeout corto. Marcar como
   outlier toda ruta cuyo código, tamaño o tipo difiera de la línea base.
   Guardar los cuerpos: un `200 application/json` suele ser el hallazgo.
3. **Leer el contenido, no sólo el status.** Buscar campos como `upstreams`,
   `backends`, `host`, `vhost`, `service`, `routes`, `target`, `proxy_pass`,
   `node`, `environment` o listas de servidores.
4. **Derivar vhosts.** Si aparece un host interno (p. ej. un nombre aleatorio
   que no está en cert SAN ni en diccionarios), probarlo desde afuera con
   SNI+`Host` (`curl --resolve nombre:443:IP`), también por HTTP:80. Primero
   registrarlo con `scripts/scope.py propose --host ... --source ... --evidence ...`
   (o `extract`); no editar `TARGET.md` a mano. En `--yolo` la política `safe`
   puede agregarlo a `ALLOWED_HOSTS`; si no, queda `PENDIENTE` en `SCOPE.md`.
5. **Vía SSRF.** Repetir el diferencial a través del fetch interno. El SSRF
   puede ser GET-only y no reenviar `Upgrade`, pero si el fetch llega al edge
   alcanza para leer el mapa; para el WebSocket hará falta un vhost/TLS directo.
   Si el endpoint SSRF tiene un campo JSON fijo, adaptar el payload al campo
   real; no asumir que el sample del frontend es el único formato.
6. **Registrar** un hecho VERIFIED con el mapa (o la ausencia explícita) y el
   artefacto. Ese hecho es la entrada de F3/F4; no es un detalle de F2.

`$TALOS_ROOT/tools/edge-probe <base-url>` automatiza el diferencial directo
contra una base y deja un `record.json` con `catalog_hash`. Para SSRF, repetir
el catálogo con `--via`, `--via-body` y `--via-header` (o registrar la plantilla
con `--register-ssrf` para la pasada automática). El endpoint se declara en
`ASSETS.md` como `tipo=ssrf`; el hecho `CTRL:` cita el artefacto `--via`.

## Vectores probados (validado en caja HTB, 2026-12)

- Un `/status` JSON de un nginx interno devolvió una lista `upstreams`;
  uno de los backends tenía un **vhost aleatorio** hacia un servicio de
  notebooks. La prueba por SNI/Host desde afuera devolvió el panel y habilitó
  el WebSocket pre-auth.
- El mismo edge respondía 200 SPA para `/nginx_status`, `/server-status` y
  `/metrics`; la ausencia de un outlier en esas rutas no significaba ausencia
  de endpoint.
- La fuerza bruta de miles de subdominios y decenas de SNI no encontró el
  vhost aleatorio. El mapa autoritativo sí.

## Privesc conocida

Este playbook no da root por sí solo: entrega la topología que habilita el
servicio interno (panel, notebook, API de administración, WebSocket). La
escalada se busca en el servicio alcanzado y se documenta en su playbook.

## Gotchas

- `200 OK` no es éxito si el cuerpo es el SPA catch-all: comparar tamaño y
  `Content-Type`.
- Un vhost aleatorio no se descubre por diccionario. Si miles de candidatos
  devuelven lo mismo, eso no prueba que no exista; prueba que falta una fuente
  autoritativa.
- Un SSRF GET-only puede servir para leer el mapa interno pero no para
  reenviar `Upgrade: websocket`; no concluir que el servicio interno es
  inalcanzable hasta probar el vhost desde afuera.
- Las rutas de estado no son sólo `/nginx_status` y `/server-status`: probar
  `/status` y variantes textuales. No copiar una lista a medias.
- Registrar un único hecho de topología con el mapa; no crear decenas de
  intenciones por lotes de puertos antes de agotar las fuentes de control.
