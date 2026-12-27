<!-- talos-playbook tags: recon,portscan,nmap -->
# Playbook — reconocimiento disciplinado (RECON v2)

Este playbook es el procedimiento operativo de F1/F2 y de cada reaparición de
superficie en F4/F7. No es una lista de herramientas: es una forma de convertir
observaciones en **activos**, **cobertura** e **hipótesis** sin gastar el
presupuesto en barridos ciegos.

Fuentes primarias: `TARGET.md`, `OBJECTIVE.md`, `ASSETS.md`, `HYPOTHESES.md`,
`FACTS.md`, `INTENTS.md`, `STATE.md` y el digest de la iteración.

## Regla de oro

Cada comando de recon debe responder una pregunta concreta y dejar un
artefacto. Si un comando no cambia el mapa, no desbloquea una hipótesis ni
produce un hecho, no se ejecuta. El producto de recon no es un barrido: es
`ASSETS.md` + hechos VERIFIED + una cola de hipótesis priorizadas.

## R0 — Alcance, objetivo y presupuesto

1. Leer `TARGET.md` y confirmar el alcance (`IP`, `Hostname`, `VHOSTS`,
   `ALLOWED_IPS`, `ATTACKER_IP`).
2. Leer `OBJECTIVE.md` y `STATE.md`: fase actual, `NEXT`, `BLOCKERS`, presupuesto
   de campaña y de iteración.
3. Revisar `ASSETS.md` y `HYPOTHESES.md` antes de proponer nada nuevo.
4. Escribir una intención OPEN con una pregunta explícita y el artefacto que
   espera. Sin intención válida no se escanea.

No se escanea un objetivo que no esté escrito. No se cambia de objetivo en la
misma campaña: si `TARGET.md` cambia, el runner marca la época y toca
re-baseline desde F1.

## R1 — Superficie de red

Orden por defecto:

1. top-1000 (o top-100 si la intención es sólo un pulso rápido);
2. fingerprint de los puertos abiertos con `nmap -sV` acotado a esos puertos;
3. `-p-` sólo si hay una justificación concreta: top-1000 agotado, hipótesis de
   servicio en puerto no común o necesidad de cobertura total justificada.

El script de superficie es:

```bash
"$TALOS_ROOT/tools/recon-fast.sh" <IP> --top 1000
```

- No ejecuta `-sV`, HTTP ni búsqueda de exploits: eso es R2/R3.
- Con `--full --rate <PPS>` ejecuta `-p-` de forma **explícita y en
  foreground**. Antes hay que medir una muestra y decidir la tasa; no existe un
  `-p-` automático en background.
- Artefactos: `notes/nmap-top<N>.txt` y `.xml`. Cada puerto abierto se registra
  como activo `port`; cada servicio, como `service`. Un puerto cerrado no es un
  activo.

Un barrido nuevo del mismo rango no reinicia la familia ni el presupuesto. Si
no cabe en el timeout, se baja la tasa, se acota el rango o se parte en lotes
con checkpoint; no se deja un comando bloqueante sin progreso visible.

## R2 — Identidad de servicio

Para los puertos abiertos, hacer el fingerprint con un comando acotado:

```bash
nmap -Pn -sV -p <PUERTOS> <IP> -oN notes/nmap-services.txt
```

Para cada servicio:

- producto, versión, protocolo, banner, `Server`, TLS/certificado, errores y
  comportamiento diferencial;
- fingerprint `VER:` con método declarado (nmap, banner, `curl`, error de app,
  certificado), producto y versión;
- mapeo CVE o ausencia explícita: `CVE-####-####` o `sin CVE conocido`;
- si existe playbook del producto en `_playbooks/`, leerlo antes de improvisar;
- registrar el activo `service` y su cobertura (`SIN_PROBAR` o `EN_CURSO`
  mientras falte versión o mapeo; `CUBIERTO` cuando ya hay identidad
  suficiente).

No se abre F3/F4 sin fingerprint. Un `401`, un error de versión o un banner
borroso son datos, no una fase terminada.

## R3 — Superficie web, API y autenticación

Para cada servicio HTTP/HTTPS:

1. **Línea base:** pedir una ruta inventada y `/` y registrar código, tamaño,
   `Content-Type` y redirecciones; el hecho debe llevar `BASE:`. Un 200 con el
   cuerpo del SPA no es un endpoint.
2. **Fuentes autoritativas primero:** `robots.txt`, `sitemap.xml`,
   `manifest.json`, `openapi.json`, `swagger.json`, `.well-known/security.txt`,
   headers, certificado, errores, HTML y bundles JavaScript.
3. **Control-plane:** correr `"$TALOS_ROOT/tools/edge-probe" <base-url>` y revisar el
   catálogo `framework/recon/control-plane.tsv` (incluye `/status`,
   `/nginx_status`, `/server-status`, `/metrics`, `/health`, `/api/version`,
   `/info`, `/debug`, `/env`, etc.). El comando deja un `record.json` con
   `catalog_hash` en `logs/recon/`; el hecho `CTRL:` debe citar ese artefacto.
   Un mapa de upstreams/backends/vhosts vale más que miles de requests.
   Si está activo `TALOS_RECON_AUTO=safe`, el runner ya hizo una pasada sobre
   las bases nuevas; leé `# RECON AUTO` en el prompt y convertí sus outliers
   en hechos/activos antes de repetir un barrido.
4. **Vhosts:** derivarlos de certificados/SAN, headers, mapa de status, errores
   o JS. Probar con `curl --resolve`/`Host`; no adivinar nombres aleatorios con
   un diccionario. Registrá el candidato con `scripts/scope.py propose` o
   `scope.py extract --evidence <artefacto>`; no edites `TARGET.md` a mano.
5. **Autenticación:** login, registro, recuperación, API tokens, cookies, roles
   y credenciales default. Registrar cada superficie `auth`.
6. **Fuzzing:** directorios, vhosts o parámetros **después** de las fuentes y
   con hipótesis. Medir tasa, usar lista acotada y registrar cobertura; un
   diccionario sin outliers no prueba ausencia.

Cada path/API/vhost relevante se registra como activo con evidencia. Los
negativos probados se registran como cobertura, no se borran.

## R4 — Topología y confianza

- Edge y backends: upstreams, proxies, mapas de estado, hostnames internos,
  IPs internas, puertos de administración.
- Relación externo/interno: qué se alcanza desde afuera y qué sólo desde
  loopback o SSRF.
- Certificados y SAN, headers de proxy, errores que filtren rutas o versiones.
- Si hay SSRF: primero el mapa autoritativo; después barrido acotado y con tasa
  medida. Nunca 65.535 puertos “porque sí”.
- Anotar la topología como hechos VERIFIED y activos; un vhost interno se prueba
  desde afuera con SNI + `Host` si corresponde.

## R5 — Cola de hipótesis

En `HYPOTHESES.md` (con `scripts/recon_state.py`):

- cada hipótesis cita activos y hechos;
- define una predicción falsable y la prueba que la confirmaría o refutaría;
- se ordena por `(probabilidad × desbloqueo) / costo` (P7);
- se promueve a una intención OPEN cuando toca ejecutarla;
- si falla, va a `DEADENDS.md` con la misma familia y `params_hash`.

Una hipótesis no ejecuta nada. No se abren dos intenciones OPEN para probar dos
hipótesis a la vez: se elige una, se prueba y se cierra.

## R6 — Cierre y traspaso

Antes de pasar de F2 a F3:

- todo servicio abierto tiene fingerprint y mapeo CVE/ausencia explícita;
- todo servicio HTTP tiene línea base y checklist de control-plane;
- los activos tienen evidencia; los `SIN_PROBAR` tienen motivo;
- el hecho de topología/control-plane es VERIFIED y lleva `CTRL:`;
- el `CTRL:` cita un artefacto `edge-probe` cuyo `catalog_hash` es el actual;
- si hay un activo `ssrf`, existe un `CTRL:` con artefacto `edge-probe --via`
  para ese endpoint;
- la cola de hipótesis tiene al menos una candidata priorizada;
- no queda un activo alcanzable sin probar con motivo explícito.
- No se marca `BLOCKED` con un activo alcanzable pendiente ni con una fuente
  autoritativa sin revisar.

El gate exige `VER:` (fingerprint + CVE/ausencia), `BASE:` (HTTP) y `CTRL:`
(control-plane) con un artefacto `edge-probe` vigente; para cada activo `ssrf`,
el `CTRL:` debe citar un artefacto `--via`. Además exige un `motivo` para cada
`SIN_PROBAR`/`EN_CURSO`. Verificá con:

```bash
python3 "$TALOS_ROOT/scripts/recon_gate.py" . --summary
```

Si se cierra F2 con deuda, se deja por escrito en `NEXT` y en `ASSETS.md`; no se
finge cobertura.

## Estados de cobertura

| Estado | Significado |
| --- | --- |
| `SIN_PROBAR` | Existe evidencia de que el activo está ahí, falta probarlo |
| `EN_CURSO` | Hay una intención OPEN que lo cubre |
| `CUBIERTO` | Se probó con evidencia; puede no tener vulnerabilidad |
| `DESCARTADO` | Se descartó con motivo y evidencia |

La cobertura no es “no encontré nada”: es “probé esto, con esta evidencia, y
este es el alcance de la prueba”.

## Reglas duras

1. Ningún comando sin propósito, hipótesis o pregunta concreta.
2. Top-100/top-1000 antes de `-p-`; medir tasa antes de un barrido grande.
3. Fuentes autoritativas antes de fuerza bruta.
4. Una línea base por aplicación; un 200 catch-all no es un hallazgo.
5. Todo puerto/servicio/vhost/endpoint con identidad se registra como activo.
6. Un resultado negativo probado es cobertura; no se borra.
7. No se explota sin `VER:`; no se cierra F2 con servicios sin identificar.
8. No se declara ausencia con una sola fuente: hacen falta dos fuentes
   independientes.
9. No se repite el mismo barrido con otro rango/vhost si no hay información
   nueva; cuenta contra la misma familia.
10. Dos iteraciones sin activo ni hecho nuevo en la misma familia de recon
    obligan a revisar cobertura, no a insistir.
11. Todo comando deja artefacto; lo que no está en disco no existe.
12. `BLOCKED` en F1/F2 exige lista de activos probados, checklist cubierta y
    motivos de los `SIN_PROBAR`.

## Lecciones de atacantes reales

Los adversarios que aparecen en incidentes no son magos: combinan **fuentes
pasivas y datos filtrados** con **escaneo activo**, y priorizan rápido lo que
probablemente da acceso. El marco MITRE ATT&CK de Reconnaissance (TA0043)
agrupa estas técnicas: Active Scanning (T1595), Gather Victim Host Information
(T1592), Gather Victim Identity Information (T1589), Gather Victim Network
Information (T1590), Search Open Technical Databases (T1596), Search Open
Websites/Domains (T1593), Search Victim-Owned Websites (T1594) y otras
relacionadas con identidad, código y credenciales. Referencia:
<https://attack.mitre.org/tactics/TA0043/>.

Lo que se traduce a TALOS (sin salir del laboratorio ni hacer ingeniería social):

- **Fuentes antes de fuerza bruta.** Certificados, headers, errores, JS,
  `robots.txt`, `sitemap.xml`, `openapi.json`, repositorios o backups del
  producto suelen revelar más que un diccionario. El edge-control-plane es el
  mismo principio aplicado a mapas de estado.
- **Credenciales y superficies de identidad.** Los atacantes buscan reutilización
  de credenciales, credenciales default, tokens y paneles expuestos. En F2 se
  mapa la superficie de auth antes de F4.
- **Priorización por oportunidad.** Un README desactualizado no vale lo mismo
  que un endpoint de administración o una API que filtra upstreams. Ordenar por
  probabilidad × desbloqueo / costo.
- **Velocidad no es volumen.** La ventaja del adversario es la automatización y
  la agregación de fuentes; nuestro equivalente es un mapa explícito y una cola
  de hipótesis, no 65.000 requests sin estrategia.
- **Evidencia antes de narrativa.** Un servicio “interesante” sin versión ni
  prueba es una hipótesis; se registra como tal y se prueba.

## Checklist de cierre F1/F2

- [ ] Top-1000/top-100 (o justificación escrita) con artefactos.
- [ ] `--full` no ejecutado por inercia; si se usó, con `--rate` y motivo.
- [ ] Todos los puertos abiertos en `ASSETS.md`.
- [ ] Fingerprint de cada servicio abierto y mapeo CVE/ausencia.
- [ ] Línea base para cada HTTP.
- [ ] Checklist de control-plane y fuentes autoritativas revisadas.
- [ ] Superficies de autenticación registradas.
- [ ] Los `SIN_PROBAR` tienen motivo; no queda un activo alcanzable sin probar.
- [ ] `HYPOTHESES.md` con hipótesis priorizada(s).
- [ ] Hechos VERIFIED y artefactos enlazados en el ledger.

## Después de F2

Recon no termina en F2. Cada vhost, endpoint, credencial o servicio nuevo que
aparezca en F4 o F7 se agrega al ledger y se evalúa su cobertura. El mismo
playbook aplica, con el presupuesto y el gate de la fase actual.
