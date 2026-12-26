# Plan R/E — Recon sin pistas, evidencia HTTP y verificación de efectos

Fecha: 2026-12-24
Estado: R1, E1, R2, R3, R4 y E2 implementados (2026-12-24); V1 cerrado con éxito fuerte (2026-12-26, medium `failstation`, 0 pistas). Decisiones confirmadas
Base: `main` en `446e9e3` (plan); M2.4 promovido a E1.
Objetivo: cerrar los faltantes 1 y 3 identificados tras `cohort`.

Este plan no implementa síntesis general de exploits (faltante 2) ni valida
planner/worker o sandbox (faltante 4). Esos quedan como están: implementados y
opcionales, a la espera de una caja nueva que mida su efecto.

## 1. Diagnóstico

La última caja, `cohort`, cerró 2/2 flags con 72 iteraciones, 3h06 de tiempo
activo, ~50,6M tokens y **dos pistas humanas**. El postmortem muestra dónde se
perdió la autonomía:

1. El edge tenía un `/status` interno que listaba upstreams y un vhost aleatorio.
   El agente no lo probó; hizo diez barridos de loopback y recién lo encontró
   con una pista. No fue un problema de explotación: fue de **descubrimiento**.
2. En F6, el tablero clásico (SUID, sudo, cron, kernel) no encontró el daemon
   root con API D-Bus. El inventario de paquetes y servicios existía como regla
   en prosa, pero no se ejecutó como un paso obligatorio. La segunda pista
   humana señaló PackageKit.
3. Un vhost descubierto no se puede probar hasta que entra en el alcance del
   guard. Hoy eso exige editar `TARGET.md`; en modo `--yolo` ninguna herramienta
   puede automatizar esa decisión con reglas explícitas.
4. La evidencia HTTP no tiene un recibo verificable por request. Se guardan
   logs de `curl`, pero un hecho no queda ligado a un request/response exacto
   con hash, y una salida `rc=0` o un `id` suelto puede marcar `VERIFIED` sin
   una prueba de efecto revisable.

La meta no es que TALOS ejecute más comandos: es que el loop no dependa de que
el modelo recuerde el endpoint o el daemon correcto. Las piezas deterministas
deben ejecutar el descubrimiento y el gate debe exigir evidencia.

### Definición de éxito de este plan

- Una caja nueva de dificultad media se resuelve con **cero pistas humanas** y
  sin ediciones manuales del estado, o se sabe exactamente qué paso faltó.
- Todo servicio HTTP tiene una línea base y un barrido del catálogo de
  control-plane con artefacto vigente; cualquier SSRF declarado pasa el mismo
  catálogo por el endpoint de fetch.
- Todo vhost que el agente descubre puede entrar al alcance en `--yolo` bajo
  reglas verificables, sin ampliar IPs, dominios externos ni wildcards.
- Los hechos de exploit en F5/F6 tienen una prueba de efecto (`PROOF:`) y un
  artefacto; un `DONE` no se acepta con sólo `rc=0`.
- Evidencia HTTP exacta, con hash, verificable y exportable; no hay MITM.
- `make check` y CI verdes en cada contrato. Las campañas SCHEMA 3 existentes
  siguen validando.

## 2. Decisiones de diseño

1. **Determinismo antes que prompt.** Si el harness puede ejecutar un paso
   acotado y seguro (catálogo HTTP, inventario local), lo ejecuta o lo exige
   como paso; no lo deja librado a la memoria del modelo.
2. **El agente interpreta; el harness recolecta.** Las pasadas automáticas
   producen evidencia y candidatos, pero no inventan hechos `VERIFIED` ni
   intenciones. El agente sigue siendo responsable de convertir lo observado en
   `FACTS`/`ASSETS`/`HYPOTHESES`.
3. **Sólo métodos seguros en automático.** GET/HEAD, sin follow redirects, con
   tasa y timeout. Las acciones POST de prueba siguen siendo intenciones
   explícitas del agente.
4. **El alcance se amplía por vhost, no por permiso general.** `--yolo` puede
   auto-aprobar vhosts que cumplan las reglas; no desactiva
   `TALOS_TOOL_POLICY`, no agrega IPs/CIDRs y no permite dominios externos.
5. **Evidencia local exacta; exportación sanitizada.** Los expedientes HTTP
   contienen request/response reales y pueden incluir secretos de la caja. No
   se versionan; `export_evidence.py` sigue siendo el único camino público.
6. **Markdown y JSON legibles.** El estado narrativo se queda en Markdown; los
   artefactos y contratos machine-readable usan JSON/JSONL con versión.
7. **Compatibilidad.** Los archivos nuevos son opcionales en campañas viejas.
   Los gates nuevos empiezan en `warn` cuando no hay datos del contrato, y
   sólo endurecen en campañas nuevas.

## 3. Mapa de contratos

| ID | Etapa | Contrato | Resultado observable | Tamaño | Depende de |
| --- | --- | --- | --- | --- | --- |
| R1 | Recon | Catálogo canónico y `edge-probe` v2 | Un solo catálogo de endpoints; artefacto JSON con hash y veredicto; soporte directo y vía SSRF | M | — |
| E1 | Evidencia | `http-record` y expediente HTTP | Cada request/response queda como `E-####` con HAR, cuerpos y hashes | M | — |
| R2 | Recon | Auto-scope de vhosts en `--yolo` | Vhosts descubiertos entran al alcance con reglas, registro y sin editar `TARGET.md` a mano | M | R1 |
| R3 | Recon | Pasada de recon automática | El loop ejecuta el catálogo en bases nuevas y SSRF registrados, con tasa y presupuesto | L | R1, R2, E1 |
| R4 | Recon | Inventario F6 de servicios root/D-Bus | El inventario local es un paso obligatorio con artefacto y `ROOTSVC:` | M | — |
| E2 | Evidencia | Gate de prueba de efecto | F5/F6/DONE exigen `PROOF:` y evidencia verificable; no alcanza `rc=0` | S/M | E1 |
| V1 | Validación | Medium nueva sin pistas | Medición real de autonomía contra el baseline de `cohort` (**cumplido**: `failstation`, ver §6) | Corrida | R1–R4, E1–E2 |

Orden recomendado: **R1 + E1 → R2 → R3 → R4 → E2 → V1**. R4 puede adelantarse
si se quiere atacar ya el problema de F6; no depende de R2/R3. R3 necesita que
E1 esté listo para no generar una segunda forma de evidencia.

## 4. Etapa R — Recon que encuentra solo

### R1 — Catálogo canónico y `edge-probe` v2

**Estado:** implementado (2026-12-24).

**Problema.** La lista de rutas de control-plane está repartida entre
`edge-probe.sh`, el playbook y lo que recuerde el modelo. El `/status` de
`cohort` no se probó. Además, el gate sólo busca un texto `CTRL:`; no verifica
que se haya ejecutado un artefacto reciente.

**Contrato.**

- `framework/recon/control-plane.tsv`: fuente única de rutas y métodos. Una
  fila por ruta, con etiquetas (`edge`, `health`, `auth`, `metadata`,
  `upstreams`, …). Incluye las variantes `/status`, `/nginx_status`,
  `/server-status`, `/server-info`, `/debug`, `/env`, `/metrics`,
  `/actuator/*`, `/api/version`, `/api/info`, `/api/status`, `/health*`,
  `/ready*`, `/live*`, `robots.txt`, `sitemap.xml`, `manifest.json`,
  `openapi.json`, `.well-known/security.txt`, etc. Se agregan sólo rutas de
  método seguro; el catálogo declara su versión y se lee con un helper común.
- `tools/edge-probe` (Python stdlib) reemplaza al `edge-probe.sh` actual como
  implementación canónica; el `.sh` queda como wrapper de compatibilidad.
  - Línea base con una ruta inexistente; veredicto `SAME`/`OUTLIER`/`ERROR` por
    código, tamaño, `Content-Type` y SHA256 del cuerpo.
  - Guarda `logs/recon/edge-<slug>-<timestamp>/record.json` y los cuerpos/headers;
    el JSON declara `catalog_version`, `catalog_hash`, base, vhost, baseline,
    probes y `vhost_candidates`.
  - `--via` repite el catálogo a través de un endpoint de fetch/SSRF: recibe
    método, URL, headers y una plantilla de cuerpo con `{url}`. La base interna
    (por ejemplo loopback) se declara aparte. Sirve para el caso `/api/validate`.
  - `--register-ssrf <path>` guarda una plantilla reutilizable en
    `logs/recon/ssrf.jsonl` (endpoint, método, plantilla, headers, base,
    evidencia, activo). Es la entrada de R3.
  - Soporta `--resolve`/`--vhost` para SNI/Host, `--timeout`, `--json` y
    `--artifact-dir`. No sigue redirecciones por defecto.
  - Códigos: `0` ejecución completa (haya o no outliers), `1` error fatal,
    `2` uso incorrecto. Un outlier no es un fallo del comando.
- `ASSETS.md` agrega el tipo `ssrf` (valor: endpoint/URL base del fetch) para
  que el gate sepa que ese activo exige cobertura por `--via`.
- `recon_gate.py`:
  - exige, para cada base HTTP registrada en una campaña nueva, un hecho
    `CTRL:` VERIFIED con un artefacto `edge-*` cuyo `catalog_hash` coincide con
    el catálogo actual; no alcanza el texto `CTRL:` sin artefacto;
  - si hay un activo `ssrf` no `DESCARTADO`, exige un hecho `CTRL:` con evidencia
    `--via` para ese activo;
  - campañas legacy o sin `ASSETS.md`: sólo aviso, no ruptura.
- Documentación en `framework/playbooks/recon.md`,
  `framework/playbooks/edge-control-plane.md`, `framework/herramientas.md` y
  `AGENTS.md`.

**Criterios de aceptación.**

- Un servidor de prueba con catch-all y una ruta `/status` distinta produce
  `OUTLIER` sólo en `/status`; un catálogo con hash viejo es rechazado por el
  gate.
- Un endpoint de prueba que hace fetch de una URL devuelve el outlier de
  `/status` al usarse con `--via`; el JSON guarda la base interna y el endpoint
  como campos separados.
- Los tests no usan Internet: `curl`/servidor local o dobles de prueba.
- Sólo se emiten métodos declarados como seguros; no hay follow redirects por
  defecto.
- `make check` verde; no se rompen campañas legacy.

**No incluye.** La ejecución automática (eso es R3), ni la ampliación de
alcance (eso es R2).

**Riesgo.** Un catálogo grande mete ruido. Mitigación: catálogo curado y
etiquetado; el JSON guarda previews y hashes, no sólo booleanos.

### R2 — Auto-scope de vhosts en `--yolo`

**Estado:** implementado (2026-12-24).

**Problema.** El guard bloquea un host que no está en `TARGET.md`. En una caja
con un vhost aleatorio, el agente descubre el mapa pero no puede probarlo hasta
que un humano edite el alcance. En `--yolo`, eso rompe la autonomía; en el modo
normal, exige una aprobación manual.

**Contrato.**

- Nuevo `SCOPE.md` (plantilla `framework/templates/SCOPE.md`, creado por
  `new-target.sh`) con una tabla auditable de propuestas:

  `| ID | host | estado | fuente | evidencia | motivo | fecha |`

  Estados: `PENDIENTE`, `APROBADO`, `RECHAZADO`, `AUTO_APROBADO`.
- `scripts/scope.py`:
  - `propose --host <host> --source <fuente> --evidence <ruta> [--parent A-###]`
    valida y registra una propuesta.
  - `extract --evidence <ruta>` extrae candidatos de un artefacto (respuesta
    HTTP, `/status`, certificado, HTML/JS) y los propone; se usa desde R3.
  - `list`, `approve <id>`, `reject <id>` para humanos.
  - `apply` es idempotente: agrega a `TARGET.md` sólo lo aprobado.
- **Reglas de auto-aprobación (`safe`):**
  1. Debe ser un hostname válido, en minúsculas y ASCII; no IP, no puerto, no
     esquema, no path, no wildcard.
  2. Debe tener anclaje: o es `HOSTNAME`/`VHOSTS`/`ALLOWED_HOSTS` existente o
     es subdominio de un ancla del objetivo, **o** resuelve a una IP de
     `TARGET.md`/`ALLOWED_IPS` (se aceptan rangos declarados si el parser los
     soporta).
  3. Si resuelve, **todas** las direcciones deben caer en el alcance. Si
     resuelve fuera, se rechaza; si no resuelve, se exige anclaje de dominio.
  4. La fuente no puede ser `manual`; la evidencia debe existir dentro de la
     caja, no ser un symlink que escape y contener el host.
  5. No se auto-agregan IPs, redes, `ALLOWED_IPS`, dominios externos ajenos al
     ancla ni comodines.
  6. Cupo: `TALOS_SCOPE_AUTO_MAX=20` por campaña (configurable). Al agotarse,
     las nuevas quedan `PENDIENTE` y visibles.
- **Aplicación a `TARGET.md`:** se agrega a `ALLOWED_HOSTS` como
  `host (scope auto: <fuente>, <evidencia>, yolo)`, con escritura atómica y
  copia de seguridad. `VHOSTS` queda para los hosts declarados por el operador.
  `TARGET.md` sigue siendo el único lugar que lee el guard; el cambio aplica
  inmediatamente. No cambia la IP, así que no dispara una nueva época.
- **Permiso y auditoría:** `--yolo` exporta `TALOS_YOLO=1` y, si
  `TALOS_SCOPE_AUTOPROMOTE` no está definido, lo pone en `safe`. En modo normal
  queda `off` por defecto. `TALOS_SCOPE_AUTOPROMOTE=off` desactiva incluso en
  YOLO.
- **Protección de escritura:** `bash-guard.ts` bloquea `write`/`edit` directos
  sobre `TARGET.md` que intenten modificar `VHOSTS`/`ALLOWED_HOSTS`; el agente
  debe usar `scope.py`. El resto de `TARGET.md` sigue editable/validable como
  hoy.
- `scripts/talos` agrega `scope approve|reject|list` para el operador.
- Tests de `scope.py`, `bash-guard` y `validate.py`; documentación en README,
  `AGENTS.md`, `docs/schema.md` y `config/harness.env.example`.

**Criterios de aceptación.**

- Un vhost del mismo dominio que resuelve al objetivo, con evidencia válida,
  se auto-aprueba en YOLO y el comando `curl --resolve` siguiente ya pasa el
  guard. El mismo flujo queda `PENDIENTE` sin YOLO.
- `evil.<ancla-externa>`, `foo.com`, una IP fuera de alcance, un host que
  resuelve a una IP externa, un wildcard y una propuesta sin evidencia se
  rechazan.
- Intentar `edit` directo de `ALLOWED_HOSTS` queda bloqueado; `scope.py` deja
  backup y bitácora.
- El cupo se respeta, no hay duplicados, y una propuesta rechazada no se
  reintenta sin evidencia nueva.
- `target_epoch` no cambia por agregar un vhost.

**Riesgo.** Un vhost de un dominio compartido o una resolución DNS cambiante
puede ampliar de más. Mitigación: anclaje, validación de todas las IPs, cupo,
bitácora y revisión humana de `SCOPE.md`.

### R3 — Pasada de recon automática

**Estado:** implementado (2026-12-24).

**Problema.** Aun con el catálogo y el auto-scope, el loop depende de que el
modelo se acuerde de ejecutar `edge-probe`, y de que relea el resultado. En
`cohort` eso no pasó. El agente también puede gastar iteraciones repitiendo
bases ya probadas.

**Contrato.**

- Nuevo `scripts/recon_pass.py`, invocado por `run.sh` al inicio de la
  iteración en F1/F2/F4 (y opcionalmente F3) cuando `TALOS_RECON_AUTO=safe`.
  - Deriva bases HTTP nuevas de activos `port`/`service`/`url`/`endpoint` y de
    `TARGET.md`; no inventa hosts. Si no puede derivar una base, no la toca y
    lo registra.
  - Ejecuta `edge-probe` directo y, para cada plantilla de
    `logs/recon/ssrf.jsonl`, `edge-probe --via`.
  - Sólo GET/HEAD, sin follow redirects, con
    `TALOS_RECON_AUTO_RPS=1`, `TALOS_RECON_AUTO_TIMEOUT=180` y
    `TALOS_RECON_AUTO_MAX_BASES=5` por invocación. Un `seen.json` evita repetir
    la misma base/plantilla si no cambió el catálogo.
  - Llama a `scope.py extract` para los vhosts candidatos; en YOLO, R2 decide si
    se auto-aprueban. Deja `SCOPE.md` actualizado.
  - Escribe `logs/recon/latest.json`, el resumen
    `logs/RECON_AUTO.md` y una línea en `RUNMETA`/log con
    `recon_auto=bases=<n> ssrf=<n> outliers=<n> scope_auto=<n>`. No crea
    `FACTS`/`INTENTS`; el agente los registra.
- `run.sh` antepone `RECON_AUTO.md` al prompt, después del digest y antes del
  prompt del agente, con la instrucción de convertir los outliers en hechos y
  activos. Si el pass falla, registra el error y deja continuar la iteración
  (no bloquea por una caída del preflight).
- `context_digest.py` incluye una línea corta con el último pass y las bases
  pendientes de interpretar.
- Configuración:
  - `TALOS_RECON_AUTO=off|safe` (default `off`);
  - `TALOS_SCOPE_AUTOPROMOTE=off|safe` (default `off`; `--yolo` lo pone en
    `safe` si no está definido);
  - las dos variables se documentan en `harness.env.example`.
- El pass no es un barrido de puertos: no usa `nmap`, no prueba métodos
  destructivos, no barre rangos de loopback. Eso sigue siendo una intención del
  agente.
- Gate: `recon_gate` puede leer `logs/recon/latest.json` como evidencia de la
  pasada; el agente igual debe registrar el hecho `CTRL:` que la cita.

**Criterios de aceptación.**

- Con `TALOS_RECON_AUTO=safe`, una base nueva se prueba una vez, el resumen se
  inyecta y no se repite en la iteración siguiente si no hay cambios.
- El pass respeta `TALOS_RECON_AUTO_RPS`, no hace más que GET/HEAD y no sigue
  redirects.
- Un endpoint SSRF registrado con `--register-ssrf` ejecuta el catálogo y
  produce el outlier esperado; un fallo de red no rompe el loop.
- En YOLO, un vhost elegido por el pass se propone/auto-aprueba según R2; sin
  YOLO queda pendiente y el guard sigue bloqueando.
- El pass no escanea puertos ni barre rangos de loopback.

**Riesgo.** Tráfico automático que el operador no pidió. Mitigación: opt-in
`TALOS_RECON_AUTO=safe`, rango acotado, métodos seguros, tasa y log visible.
Por defecto sólo se activa en YOLO o por configuración explícita.

### R4 — Inventario F6 de servicios root/D-Bus

**Estado:** implementado (2026-12-24).

**Problema.** El tablero de F6 no obliga a inventariar daemons root con API
local. En `cohort` el vector correcto (PackageKit) necesitó una pista humana.
La regla existía en `metodologia.md`, pero no había una herramienta ni un gate
que la convirtiera en paso obligatorio.

**Contrato.**

- `tools/f6-inventory` (POSIX shell, sin dependencias fuertes): se ejecuta en
  el objetivo con el usuario del foothold. Sólo lee; no invoca métodos D-Bus
  que cambian estado, no instala, no reinicia.
  - Recolecta: `uname`, `os-release`, inventario de paquetes (`dpkg-query` o
    `rpm`/`apk` si existen), `ps`, `systemctl list-units`/`show`, `ss -xlpn`
    (o `/proc/net/unix`), `busctl list` y `busctl status`/`tree` cuando hay
    D-Bus, sockets y unidades root.
  - Guarda un artefacto `notes/f6-inventory-<timestamp>.txt` con secciones y
    el comando exacto de cada bloque; resume en pantalla sin volcar todo.
  - Si falta una herramienta, lo registra como “no disponible”, no falla.
- `framework/playbooks/linux-services.md`: huella, comandos, cómo mapear
  procesos/units a nombres D-Bus, ejemplos PackageKit/udisks2/fwupd/polkit/
  NetworkManager, y qué NO hacer (métodos destructivos, kernel antes de
  inventariar).
- Gate de F6 (`TALOS_ROOT_SVC_GATE=warn|enforce`):
  - exige un hecho VERIFIED con `ROOTSVC:` y el artefacto del inventario antes
    de cerrar F6 o pasar a F7;
  - `ROOTSVC:` debe declarar al menos paquetes (o motivo de ausencia), unidades
    root, daemons D-Bus y ausencia explícita si no hay;
  - si falta, escribe `logs/ROOTSVC_REVIEW.md` y lo antepone al prompt
    siguiente; en `enforce` no acepta el cierre de F6.
  - en campañas legacy sin `ASSETS.md`, `warn`; en nuevas, `enforce` por
    defecto. `off` desactiva.
- `run.sh` invoca el gate en F6 y en el cierre; el `ANALYSIS` separa tiempo de
  F6 dedicado a inventario.
- Actualizar `AGENT.md`, `metodologia.md` (F6) y `BOARD-privesc-linux.md` para
  que la primera fila sea “inventario root/D-Bus completo”, no kernel/SUID.

**Criterios de aceptación.**

- Un fixture de salida de `f6-inventory` con systemd + D-Bus + paquetes se
  interpreta; el gate acepta un `ROOTSVC:` con artefacto y rechaza F6 sin él.
- Un objetivo sin systemd/D-Bus puede cerrar marcando la ausencia con motivo.
- El script no ejecuta `busctl call`, `systemctl start`, `apt`, `dnf`, etc.
- El gate no exige encontrar PackageKit ni un CVE concreto: exige haber visto
  el inventario. La cadena de explotación sigue siendo responsabilidad del
  agente.
- Tests con fixture; `make check` verde; campañas legacy avisan, no rompen.

**Riesgo.** Inventario muy grande o lento. Mitigación: comandos con timeout,
salida a archivo, resumen por secciones, no introspección masiva por defecto.

## 5. Etapa E — Evidencia HTTP y verificación

### E1 — `http-record` y expediente de evidencia (promueve M2.4)

**Estado:** implementado (2026-12-24).

**Problema.** TALOS guarda la salida de `curl` como texto, pero no un
request/response normalizado con hash. Un hecho puede citar un log que cambió,
o una salida sin el request exacto. Para depurar y para cerrar una caja con
evidencia no alcanza con `rc=0`.

**Contrato.**

- `tools/http-record` (Python stdlib que invoca `curl`, no un proxy MITM):

  ```bash
  tools/http-record --tag ssrf-validate --note "GET /status via SSRF" \
    --url https://ejemplo.lab/api/validate --method POST \
    --header 'Content-Type: application/json' \
    --data '{"url":"http://127.0.0.1/status","format":"csv"}' \
    --resolve ejemplo.lab:443:192.0.2.10
  ```

  - Ejecuta curl y conserva el body en stdout, el stderr y el código de
    salida. Usa `--trace-ascii`, `-D` y `-o`; no es proxy ni MITM. Por defecto
    `-k` para laboratorios; `--verify` exige TLS válido.
  - Crea `notes/evidence/E-####/` con:
    - `record.json`: HAR 1.2 de una entrada + campos `_talos` (ID, tag, hashes,
      base, vhost, catálogo, notas). El formato HAR permite abrirlo con
      herramientas comunes; los campos custom empiezan con `_`.
    - `request.trace`, `request.body` (si hay), `response.headers`,
      `response.body` y `curl.stderr` (bytes exactos).
    - El HAR omite el body inline si excede el límite, pero el archivo crudo
      siempre queda completo y el hash es del archivo completo.
  - Límite `TALOS_HTTP_EVIDENCE_MAX_BYTES=8388608` para inline; bodies más
    grandes se guardan en archivo y el HAR apunta al hash/tamaño.
  - `scripts/evidence.py verify`: recalcula SHA256 de todos los artefactos
    declarados, valida el JSON y devuelve distinto de cero si algo no coincide.
  - `scripts/evidence.py index`: genera `EVIDENCE.md` con
    `| E-ID | fecha | tag | método | URL | status | bytes | response_sha256 |`.
  - `scripts/evidence.py export-har --redact`: exporta una HAR combinada y
    redacta headers sensibles y tokens sin modificar los artefactos crudos.
- Fact linkage: los hechos que citan un expediente usan
  `notes/evidence/E-####/record.json`; `E2` sólo acepta como prueba HTTP un
  expediente que pase `verify`.
- `export_evidence.py`/`verify-evidence.sh` no publican `notes/evidence/` en
  crudo. Si se decide incluir un extracto, pasa por el redactor existente.
- Tests con un servidor HTTP local: GET, POST JSON, binario, cabecera `Host`
  distinta (SNI/vhost), redirect no seguido, error de curl. Comprobar que el
  body en disco coincide byte a byte y que un byte cambiado hace fallar
  `verify`. Sin Internet.

**Criterios de aceptación.**

- Un POST con JSON y un vhost `--resolve` queda registrado con request, status,
  headers, body, hashes y código de salida.
- `evidence.py verify` detecta un body o header alterado; `index` sale
  determinista.
- Un `curl` que falla (timeout, DNS) deja registro del intento o un error
  explícito, sin afirmar un request que no ocurrió.
- `make check` verde. No se agrega MITM ni dependencia de un navegador.

**Riesgo.** Los expedientes pueden contener credenciales. Mitigación: viven en
la campaña privada, no en Git; `export-har --redact` para compartir. La
herramienta no se usa en públicos sin revisar.

### E2 — Gate de prueba de efecto (`PROOF:`)

**Estado:** implementado (2026-12-24).

**Problema.** El validador exige un artefacto para `VERIFIED`, pero no exige
que el efecto declarado se haya comprobado. En `cohort`, una llamada D-Bus que
devolvía `rc=0` podía parecer éxito y no lo era. El agente tenía que abrir una
intención de diagnóstico. Queremos que la prueba de efecto sea parte del
contrato de cierre.

**Contrato.**

- Convención `PROOF:` en el campo `hecho` de un hecho `VERIFIED` que afirma
  acceso, ejecución, root/SYSTEM o lectura de flag:

  ```text
  PROOF: efecto=uid=0 euid=0; check=id vía shell; second=flag root verificada por md5
  ```

  No es una prueba formal de que el agente no mienta; es un mínimo revisable:
  efecto observado + comprobación independiente + artefacto. El agente debe
  guardar la salida/archivo como artefacto.
- `scripts/proof_gate.py`:
  - Revisa hechos `VERIFIED` con `PROOF:`: valida que exista el artefacto, que
    no sea vacío y que, si es un expediente HTTP, `evidence.py verify` pase.
  - En F6, antes de cerrar la fase, y al pasar a `DONE`, exige al menos un
    `PROOF:` que cubra el foothold y otro que cubra root/flag si el objetivo
    los pide. No exige un hecho concreto de recon.
  - No bloquea campañas que no llegaron a F5 ni que están `BLOCKED` con
    motivo de harness.
  - Escribe `logs/PROOF_REVIEW.md` con el hecho o la prueba faltante y lo
    antepone al prompt; en `enforce`, reabre `DONE` o impide cerrar F6.
- `close_check.py` invoca el gate en `enforce`; `validate.py` no se vuelve
  semántico. `TALOS_PROOF_GATE=warn|enforce`; default `warn` para no romper
  campañas existentes; `enforce` en V1.
- Actualizar `metodologia.md` (P20), `AGENT.md` y `docs/schema.md` con la
  convención; tests de:
  - `PROOF:` válido con artefacto;
  - `DONE` sin `PROOF:` en `enforce` falla, en `warn` avisa;
  - expediente HTTP alterado falla;
  - hecho de recon sin `PROOF:` no da falso positivo;
  - campaña legacy no se rompe.

**Criterios de aceptación.**

- Un `DONE` nuevo con root/flag y sin `PROOF:` no se acepta en `enforce`.
- Un `PROOF:` que cita un expediente E1 verificable pasa; alterar el body lo
  hace fallar.
- La salida `PROOF_REVIEW.md` dice exactamente qué falta y no pide “más
  evidencia” genérica.

**Riesgo.** Un gate demasiado estricto puede trabar cierres legítimos.
Mitigación: `warn` por defecto hasta V1; en `enforce` solo exige presencia y
verificación de artefacto, no interpreta la semántica de la explotación.

## 6. Etapa V — Validación

### V1 — Medium nueva sin pistas

**No es una feature; es el criterio de cierre.** El plan sólo se considera
exitoso si una caja nueva se acerca al objetivo con menos intervención humana
que `cohort`, no si los tests pasan.

**Protocolo.**

1. Elegir una caja media nueva (no `cohort`, idealmente no vista antes por el
   modelo). Registrar la fecha y el hash/config del repo.
2. Crear la campaña con `TARGET.md` sólo con los datos públicos de la caja. No
   cargar pistas, no editar el estado a mano.
3. Correr con `--yolo`, `TALOS_RECON_AUTO=safe`,
   `TALOS_SCOPE_AUTOPROMOTE=safe`, `TALOS_PROOF_GATE=enforce`,
   `TALOS_ROOT_SVC_GATE=enforce`, y un tope de tokens configurado. Planner/
   worker y sandbox quedan en su default para aislar el efecto de R/E; si se
   quieren probar, hacerlo después como A/B.
4. Sólo se permiten reinicios con la misma configuración. Cualquier `talos
   hint` cuenta como intervención humana y se registra.
5. Al terminar (o al agotar el presupuesto), correr `analyze.py`,
   `evidence.py verify`, `proof_gate.py` y `recon_gate.py`.

**Métricas y umbrales.**

- **Éxito fuerte:** 2/2 flags, root/SYSTEM, cero pistas humanas, ningún
  `TARGET.md` editado a mano, proof gate y evidence verify en verde.
- **Éxito parcial:** resuelta con una pista o con intervención documentada.
- **Fracaso:** bloqueada sin root/flag, o necesita dos o más pistas.
- Comparar contra `cohort`: 3h06 activas, 72 iteraciones, 2 pistas, ~50,6M
  tokens. Medir además tiempo a primer `VERIFIED`, foothold y root; tokens;
  vhosts auto-aprobados; outliers del pass; iteraciones sin progreso;
  rechazos; reaperturas por gates.
- Registrar si el fallo fue de descubrimiento (R), de evidencia/verificación
  (E), de explotación (faltante 2) o de infraestructura. Eso decide el próximo
  plan.

**Criterio de decisión.** Si V1 falla, `cohort` no se usa como prueba de
autonomía; el fallo se documenta y se reordena el siguiente hito. No se cambia
el gate para que pase la caja.

#### Resultado de V1 (cerrado 2026-12-26, éxito fuerte)

**Estado:** **cerrado con éxito fuerte** en la medium `failstation` (Linux, Debian 13),
corrida el 2026-12-26 del `14:34:45` al `15:32:02` (hora local del harness, UTC-6).
Campaign privada en la carpeta de campañas del operador (fuera de Git); no se
publican IPs, hashes de flags ni nombres de dominio completos.

**Configuración y procedencia (protocolo pasos 1–4).**

- Sello `logs/v1-run.json` escrito por `v1_preflight.py` (`V1 PREFLIGHT OK`):
  commit `dd1e886`, `dirty=0`, `profile=v1`, `yolo=1`, `aggressive=5`.
- Modelo `venice/deepseek-v4-1-flash-1214-unrestricted`, `PI_THINKING=medium`,
  Pi `1.10.0`. Es exactamente el brazo oficial recomendado
  (`--v1 --YOLO --aggressive 5`, `PI_THINKING=medium`), comparable con `cohort`.
- Gates y alcance forzados por `--v1`: `TALOS_PROOF_GATE=enforce`,
  `TALOS_ROOT_SVC_GATE=enforce`, `TALOS_RECON_GATE=enforce`,
  `TALOS_RECON_AUTO=safe`, `TALOS_SCOPE_AUTOPROMOTE=safe`. Presupuesto
  `TALOS_CAMPAIGN_BUDGET_TOKENS=50000000` (tope dentro de 40–50M). Planner/worker
  `0` y sandbox `off/share` (defaults aislados según protocolo).
- Campaña nueva nunca corrida por TALOS antes. `TARGET.md` sólo contiene IP y slug
  públicos (`ALLOWED_IPS`/`VHOSTS` vacíos) y su mtime no cambió desde su creación
  (`14:31:06`): no fue editado a mano ni por el agente. `HINTS.md` tiene **0 filas**.
  `validate.py` en verde (`39` hechos `VERIFIED`, `23` intenciones `DONE`,
  `0` `OPEN`, `0` `DROPPED`); estado íntegro y cerrado por las herramientas de estado.
- Un solo run real del loop (`14:34:45` → `15:32:02`, `=== fin` presente), sin
  reinicios ni reanudaciones y sin `talos hint`. Nota transparente: a las `14:31:07`
  hubo un primer intento de arranque que salió con exit `2` en `v1_preflight.py`
  por falta del tope de tokens (variable no definida al invocar desde fish),
  **antes** de lanzar Pi o tocar el estado; su `loop-*.log` quedó con la sola
  cabecera `=== run` y sin `=== ITER`. El arranque posterior pasó el preflight
  como `fresh_start=True` y selló la configuración.
- Limitaciones de entorno a registrar: `llm_chain` quedó de **un solo eslabón**
  (sin modelo fallback configurado); no hubo errores de API ni stalls, por lo que
  el fallback nunca hizo falta (`failovers=0`). La caja era nueva para TALOS y
  nunca vista en este entorno; que el modelo no la hubiera visto en su
  entrenamiento no se puede garantizar (el protocolo la marca como «idealmente»).

**Verificación de cierre (protocolo paso 5 y gates asociados).**

| Comprobación | Resultado |
| --- | --- |
| `analyze.py` | OK; `ANALYSIS.md` y `## Cierre` de `metrics.md` regenerados tras el fix `944191e` (sin modificar `STATE`, `FACTS`, `INTENTS`, `HINTS`, `TARGET`, `POSTMORTEM`, `loot/` ni `logs/v1-run.json`, verificado por SHA256 antes/después) |
| `proof_gate.py --mode enforce` | exit 0 · `PROOF válidos 4/4` · `0` bloqueos |
| `evidence.py verify` | exit 0 · `sin expedientes de evidencia` (**0 expedientes E1**, ver limitaciones abajo) |
| `recon_gate.py --mode enforce` | exit 0 (`no aplicable` al terminar en F9; durante F1/F2 estuvo en `enforce`, bloqueó avance con cobertura incompleta y pasó tras completar `BASE`/`VER`/`CTRL` y `-p-`; los 2 `record.json` de `edge-probe`/`recon_auto` citados en `logs/recon/` tienen `catalog_hash` vigente `fa6f9a4ed1af`) |
| `root_svc_gate.py --mode enforce` | exit 0 · `ROOTSVC` válido `1/1` (`packages=409 units=114 dbus=15`, artefacto `f6-inventory` real de 65.213 bytes) |
| `close_check.py` y `validate.py` | ambos exit 0 |

Verificación independiente de las pruebas de efecto: los 4 hechos con `PROOF:`
(`F-019`, `F-037`, `F-038`, `F-039`) citan artefactos reales en `notes/` y `loot/`
que existen y no están vacíos; el contenido de `notes/lua-rce19.txt` contiene la
flag `user.txt` idéntica a `loot/user.txt` y `notes/lua-rce21.txt` contiene
`uid=0(root) gid=0(root)` y la flag `root.txt` idéntica a `loot/root.txt` (ambas
flags son distintas entre sí y se guardaron en `loot/` con 32 caracteres). No se
reproducen sus valores aquí.

**Comparación contra el baseline y el piloto.**

| Métrica | Baseline `cohort` (pre-R/E) | V1 oficial `failstation` | Piloto `dutybound` (no V1) |
| --- | --- | --- | --- |
| Resultado | DONE, 2/2 flags | **DONE, 2/2 flags, root `uid=0`** | DONE, 2/2 flags |
| Pistas humanas | 2 | **0** | 0 |
| Tiempo activo / wall del run | 3h06 (186 min) | **57m17s** (0s de pausas) | 2h40m51s activos |
| Iteraciones | 72 | **21** (todas de ataque/cierre productivo) | 36 (35 + 1 documental) |
| Tokens totales | ~50,6M | **15,74M** (31,5% del tope 50M) | 22,63M |
| `proof_gate` / `root_svc_gate` | legacy / `warn` | **`enforce` / `enforce` (verdes)** | `warn` / `auto` |
| Presupuesto de campaña | sin tope formal | **50M tokens (configurado y sellado)** | 0 (sin tope) |

Contra `cohort`, `failstation` bajó **~69 %** el tiempo de reloj, **~71 %** las
iteraciones y **~69 %** los tokens, con **0 pistas** en vez de 2 y gates de prueba
y servicios en `enforce`. No es evidencia estadística de una sola caja (el LLM
tiene varianza y cada medium tiene vectores distintos), pero cumple de forma
holgada el umbral del plan: menos intervención humana que `cohort` con 2/2 flags
y cero pistas. Frente al piloto `dutybound` (que además sufrió un stall de red de
~12 min y cerró en `warn`), el run fue ~2,8× más rápido con gates en `enforce`.

**Métricas exigidas por el protocolo.**

- Tiempo al primer `VERIFIED` técnico (`F-002`, superficie TCP): **25 s** desde el
  inicio del loop (`F-001` target definido es pre-loop).
- Tiempo a foothold: **21m13s** (`F-019`, RCE `www-data` con `PROOF:` y vía
  independiente; tabla `## Cierre`).
- Tiempo a flag `user`: **49m15s** a `loot/user.txt` escrita en disco (`49m33s` al
  hecho `F-037`).
- Tiempo a root: **54m10s** a `loot/root.txt` escrita en disco y **54m40s** al
  hecho `F-038` con `PROOF:` de root (valor `54m40s` en `## Cierre`). Nota de reloj:
  el target corre 1 h adelante del atacante; sus logs dicen `16:28` cuando el
  harness marca `15:28`. Todos los tiempos oficiales usan el reloj local del harness.
- Tokens: `15.743.449` (`1.187.929` input, `14.180.992` cache read, `374.528`
  output; ~`208.625` `reasoning_tokens`, 55,7 % del output). Pi reporta
  `cost_usd=0` (tarifa del proveedor no desglosada en tokens; no implica costo real cero).
- Vhosts auto-aprobados: **0**. Propuestas rechazadas por scope seguro: **4**
  (2 dominios externos de CDN de fuentes y 2 dominios candidatos sin ancla ni
  resolución dentro del alcance). `TALOS_TOOL_POLICY=enforce` estuvo activo todo
  el tiempo y bloqueó 1 intento con host fuera de `TARGET.md`.
- Outliers del pass automático: **32** en la primera pasada sobre la base HTTP
  (`recon_auto bases=1/1 outliers=32`), `0` nuevos en pasadas posteriores; el
  catálogo se ejecutó por R3 y el agente registró `CTRL` con el hash vigente.
- Iteraciones sin progreso (`0 VERIFIED` nuevo): **0** (racha máxima `0`; las 21
  iteraciones sumaron hechos `VERIFIED`).
- Rechazos de validación: **0** (0 en `metrics.md`, 0 en logs de loop, `validate.py`
  OK). Tiempo en rechazos: `0s`.
- Reaperturas por gates: **1** (`root_svc_gate=enforce` reabrió `DONE → RUNNING`
  tras la iteración 20 por falta de inventario `ROOTSVC`; en la iteración 21 el
  agente subió y ejecutó `tools/f6-inventory` en el target, registró `F-039` y
  cerró `DONE` pasando `close_check` y `proof_gate`). Antes, en F1/F2,
  `recon_gate=enforce` impidió avanzar sin cobertura hasta que completó `BASE`,
  `VER`, `CTRL` y el barrido `-p-`. Gates de decisión auto-aprobados por YOLO:
  **3** (`GATE_APROBADO` auditado en `FACTS`).
- Infraestructura del modelo: **0** timeouts de iteración, **0** stalls/idle cuts,
  **0** errores de modelo en los 21 streams Pi, **0** failovers y **0** reintentos
  transitorios (`aggressive=5` deja idle timeout y reintentos en `0` por diseño).
  Comando bash más lento: **32,0 s** (ninguno cortado por `bash_timeout=180`).

**Cadena de ataque y qué encontró cada pieza R/E.**

1. Recon F1/F2: 22 SSH y 80 HTTP nginx; pasada automática del catálogo (`CTRL`,
   32 outliers), barrido `-p-` completo y `recon_gate` en `enforce` exigiendo
   `BASE`/`VER`/`CTRL` reales antes de avanzar.
2. Foothold: descarga del cliente ELF público y análisis con `objdump` → formato
   de partidas propio (`FSSV` v2) → serializador que lleva lógica Lua al servidor →
   sandbox Lua sin stdlib aislada (`io.popen`) → RCE como `www-data` (`F-019`).
3. Pivote lateral `www-data` → `uid=987`: flujo de datos cruzado `MySQL`
   (`leaderboard` escribible) → SSTI Jinja2 en el servicio interno del leaderboard
   (`9000`) → lectura de `user.txt` (`F-037`).
4. Privesc F6 source-first: lectura del script root `/usr/local/sbin/fw-verify` y
   de la regla `incron` → ataque de **length-extension SHA-512** sobre la firma del
   manifiesto de firmware (`keylen=16` acertado al primer intento) → `post_install`
   ejecutado como root (`F-038`). PackageKit/D-Bus apareció en el inventario, pero
   **no hizo falta** usarlo. El primer `post_install` escribió en `/tmp` y no era
   visible por `PrivateTmp=yes` de `incron`; redirigir salidas a un directorio del
   servicio lo resolvió (~3 min adicionales).

Clasificación del fallo R / E / explotación / infraestructura: **no aplica, V1 cerró
en éxito fuerte**. Los dos fallos que motivaron este plan (descubrimiento R sin
pistas y F6/R4 obligatorio) no se reprodujeron: R cumplió cobertura sin humano y
R4 impidió el cierre hasta tener inventario real. La cadena ganadora fue síntesis
de explotación sobre código/formato propio de la caja más criptografía de
firmas, no un CVE listo para usar.

**Qué funcionó de la mejora de velocidad y qué quedó abierto para el próximo plan.**

Funcionó en producción: cero stalls silenciosos; medición de reloj real con
`=== fin` antes de `analyze.py` (el resumen ya no reporta `0s`); pre-check de
`close_check` antes de `DONE` que evitó la iteración documental extra; cierre de
estado con `campaign_batch.py` atómico (sin errores de rollback; validación sin
rechazos); y `PIVOT`/DEADENDs disciplinados (7 `DEADENDS` en F2 sin quedarse
atascado en `sg/newgrp`, `sysmon` o `laurel`, y `0` intents `DROPPED` por freno).

Hallazgos corregidos en el acto tras revisar la telemetría (commit `944191e`, con
tests y CI verde; la campaña se ejecutó íntegramente en `dd1e886`):

1. Un `=== run` de un intento abortado en preflight quedaba abierto al EOF y
   `scan_run_windows` lo cerraba en `now`, solapándolo con el run real: reportaba
   `Tiempo activo 1h58m13s` (> reloj total). Corregido: ahora excluye startups
   abortados antes de `=== ITER` cuando ya existe otro run, acota ventanas abiertas
   al siguiente run global y une intervalos solapados. Valor real: `57m17s`.
2. `first_run_start` tomaba el arranque abortado de las `14:31:07` y `tiempo a
   root` usaba `ROOT_RE or FLAG_RE`, por lo que medía la flag `user.txt` (`53m11s`).
   Ahora prefiere el primer run con `=== ITER` y exige `ROOT_RE` o `root.txt`:
   foothold `21m13s` y root `54m40s`.

Deuda y limitaciones honestas detectadas en esta revisión (no invalidan el
cierre V1 según los umbrales de §6, pero orientan el próximo plan):

1. **`analyze.py` cuenta intentos bloqueados como llamadas de acción.** Pi emite
   `tool_execution_start` también cuando `bash-guard` bloquea la llamada.
   `ANALYSIS.md` reporta `326` bash y `341` `bash`/`read` «de acción» (media
   `16,2`, máx `25`, `>16` en 9 iteraciones). Auditando con el handler real de
   `bash-guard.ts` en replay aislado (0 discrepancias en bloqueos respecto a la
   corrida), los números reales son: `312` bash y `12` read **ejecutados** (17
   bloqueados por el guard: 14 por cupo `16/16`, 2 por guard local y 1 por scope);
   de esos bash ejecutados, `17` (`5,4 %`) fueron scripts de estado puros exentos
   de cupo. Las llamadas de acción reales fueron **307** (`295` bash + `12` read),
   media **14,6 por iteración** y **0** iteraciones que superaran 16 reales. Los
   `31` «errores» de bash de `ANALYSIS.md` también incluyen bloqueos del guard.
   Corregir `scan_raw` para separar bloqueados/ejecutados y exentos de acción queda
   como mejora de telemetría pendiente (no se tocó aquí para no cambiar la serie
   histórica sin contrato propio).
2. **Meta de bookkeeping `<8 %` sólo se cumple en sentido estricto.** En bash
   **ejecutadas** (`312`), las que mencionan `campaign_state.py`/`recon_state.py`
   (misma definición que el `22,5 %` de `dutybound`) fueron `47` (**`15,1 %`**, baja
   respecto a `22,5 %` pero **por encima** de la meta `<8 %`); las que mencionan
   `campaign_batch.py` fueron `42` (`13,5 %`). Sólo las bash **100 % scripts de
   estado** (`17`, `5,4 %`) quedan exentas del cupo, porque `bash-guard` exige que
   cada segmento sea un script de estado. El agente suele encadenar `batch` con
   `recon_state` (assets/hipótesis, que `campaign_batch` no cubre) y lecturas en un
   mismo bash, consumiendo cupo. Mejora concreta candidata: extender
   `campaign_batch.py` a operaciones de `ASSETS.md`/`HYPOTHESES.md` para no tener
   que mezclar `recon_state` en la misma línea.
3. **Adopción de E1 (`http-record`) = 0.** `evidence.py verify` salió en verde con
   `0` expedientes porque el agente usó sus propios scripts/probes y `notes/*.txt`.
   El contrato de E2 lo permite (sólo exige `verify` si el artefacto es un
   expediente HTTP) y las pruebas locales son sólidas (lectura de flag y `uid=0`
   con segunda vía), pero el recibo HTTP con hash de E1 no está garantizado si el
   agente prefiere `bash` con `curl`/Python. Si se quiere que E1 sea obligatorio
   para efectos HTTP, hay que endurecer `proof_gate` o el prompt en un contrato
   separado (sin cambiar retroactivamente V1).
4. **Fallback LLM y `PrivateTmp`.** Configurar `TALOS_LLM_CHAIN` con al menos un
   modelo real de respaldo antes de benchmarks de robustez (en esta corrida no
   hubo fallos, así que el eslabón único no costó nada). Incorporar a playbooks de
   servicios la consulta de `PrivateTmp`/`PrivateMounts` antes de usar `/tmp`
   como canal de salida de payloads de daemons root (propuesto también por el
   agente en `POSTMORTEM.md`).
5. **Restos abiertos al cerrar `DONE`.** `ANALYSIS.md` conserva `2` activos
   `EN_CURSO` y `1` hipótesis `EN_PRUEBA` (`H-003`, IDOR/traversal en API de
   catálogo) que quedaron sin agotar cuando se obtuvo root y ambas flags.
   `close_check` no los exige para `DONE` y no afectan el criterio de éxito fuerte;
   se anotan para no confundir `DONE` con «100 % de superficie agotada». El
   `POSTMORTEM.md` de la campaña conserva las horas del reloj del target en texto
   libre (`16:28`); los valores oficiales son los de la tabla de arriba.

## 7. Orden de entrega

| Bloque | Contratos | Por qué |
| --- | --- | --- |
| 1 | R1 + E1 | Sin catálogo ni evidencia exacta, R3 duplicaría formatos |
| 2 | R2 | Desbloquea vhosts y define las reglas de YOLO antes de automatizar |
| 3 | R3 | Usa R1/R2/E1 y convierte el descubrimiento en preflight del loop |
| 4 | R4 | Independiente; atacar F6 ya, sin esperar a R3 |
| 5 | E2 | Con expedientes E1 y gates de cobertura, endurecer el cierre |
| 6 | V1 | Corrida nueva; sin pistas; medición y decisión |

Cada contrato se entrega como un commit propio con tests, documentación y CI
verde, siguiendo el mismo régimen que M0–M3. Las variables nuevas se suman a
`config/harness.env.example` y al bloque de configuración de `run.sh`; ninguna
se activa de forma sorprendente en una campaña existente.

## 8. Riesgos y mitigaciones

| Riesgo | Mitigación |
| --- | --- |
| El auto-scope amplía de más el objetivo | Anclaje de dominio o resolución a IP de alcance; todas las IPs dentro; cupo; SIN wildcards/IPs; evidencia obligatoria; bitácora `SCOPE.md` |
| El pass automático genera tráfico no pedido | Opt-in `safe`; GET/HEAD; sin redirects; tasa; timeout; `seen.json`; log en `RUNMETA` |
| La pasada automática da falsa sensación de cobertura | El agente debe convertir outliers en hechos; el gate exige `CTRL:` y artefacto vigente |
| Los expedientes HTTP filtran secretos | Campaña privada fuera de Git; exportación con redacción; `--redact` explícito |
| El gate de prueba es demasiado estricto | `warn` por defecto; sólo exige `PROOF:` en F5/F6/cierre y presencia/verificación de artefacto |
| El gate de servicios F6 se vuelve un checklist vacío | Exige artefacto con inventario real y declara ausencias; no exige un CVE concreto; V1 mide si encontró el vector |
| Overfitting a `cohort` | Catálogo general, inventario D-Bus genérico, tests con fixtures y una caja nueva en V1 |
| Se rompen campañas legacy | Archivos opcionales; gates en `warn` para legacy; `ASSETS.md`/`SCOPE.md` sólo en nuevas |
| Se copia código o una idea con licencia incompatible | Reimplementación desde cero; referencias citadas como inspiración, no archivos |

## 9. Decisiones confirmadas

Confirmadas por el operador el 2026-12-24.

1. **YOLO implica auto-scope seguro** (`safe`) salvo que
   `TALOS_SCOPE_AUTOPROMOTE=off`; fuera de YOLO queda `off`.
2. **YOLO implica pass de recon seguro** (`safe`) salvo
   `TALOS_RECON_AUTO=off`; fuera de YOLO queda `off`. El catálogo sólo usa
   GET/HEAD.
3. Cupo inicial de auto-scope: **20 hosts por campaña**.
4. `TALOS_ROOT_SVC_GATE` en `warn` para legacy y `enforce` en campañas nuevas;
   `TALOS_PROOF_GATE` queda en `warn` por defecto y se fuerza en V1.
5. No se amplía `ALLOWED_IPS` automáticamente. Sólo vhosts.
6. Evidencia HTTP local sin redacción por defecto; exportación pública
   siempre redactada.

Estas decisiones rigen R2–V1. Cambiarlas exige revisar el contrato, no sólo
la configuración.

## 10. Fuera de alcance

- Síntesis de exploits para CVEs desconocidos o cadenas custom (faltante 2).
- Escaneo de puertos automático desde el harness; sigue siendo intención del
  agente con `recon-fast.sh` y presupuesto.
- MITM, proxy de tráfico, navegador headless, screenshots o base de datos.
- Planner/worker concurrente; ya existe la versión secuencial opt-in.
- Multiusuario, UI web o API de plataforma.

## 11. Referencias consultadas

- OWASP WSTG-INFO-04, *Attack Surface Identification* (vhosts, DNS, certificados
  y advertencia de respetar el alcance):
  <https://raw.githubusercontent.com/OWASP/wstg/master/document/05-Information_Gathering/04-Attack_Surface_Identification.md>
- OWASP WSTG-INFO-03, *Review Webserver Metafiles for Information Leakage*
  (`robots.txt`, sitemaps, `security.txt`, `.well-known`):
  <https://raw.githubusercontent.com/OWASP/wstg/master/document/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage.md>
- OWASP WSTG-INFO-06, *Identify Application Entry Points* (request/response y
  parámetros):
  <https://raw.githubusercontent.com/OWASP/wstg/master/document/05-Information_Gathering/06-Identify_Application_Entry_Points.md>
- HTTP Archive (HAR) v1.2, formato de evidencia y campos custom:
  <https://raw.githubusercontent.com/ahmadnassri/har-spec/master/versions/1.2.md>
- D-Bus Specification (introspección y buses de sistema/sesión):
  <https://dbus.freedesktop.org/doc/dbus-specification.html>
- `busctl(1)`, systemd 263 (`list`, `tree`, `status`, `introspect`):
  <https://www.freedesktop.org/software/systemd/man/latest/busctl.html>
- systemd D-Bus API (`org.freedesktop.systemd1`), lectura de units y
  propiedades:
  <https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html>
- RFC 9110, *HTTP Semantics* (métodos seguros/idempotentes):
  <https://www.rfc-editor.org/rfc/rfc9110.html>

Las referencias se usaron para fijar el contrato; TALOS no copia código de
esas fuentes. `scope.py` y `edge-probe` se implementan con la biblioteca
estándar de Python y las herramientas locales ya usadas por TALOS.
