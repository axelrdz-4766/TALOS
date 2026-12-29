# Lecciones aprendidas

Este documento lista defectos reales encontrados al revisar las primeras 7 campañas antes
de publicarlas y cómo quedaron resueltos. Sirve como registro de ingeniería y
como guía para no repetirlos.

## Reproducibilidad

1. **Flag de Pi incorrecto.** El runner y el comando manual usaban
   `--no-sessions`; Pi 1.10.0 responde `Unknown option` y el flag correcto es
   `--no-session`. Corregido en `run.sh` (verificado contra el binario).
2. **Modelo no pasado al proceso.** `loop.sh` definía `MODEL` pero nunca lo
   pasaba a Pi, y el identificador heredado por defecto no era un ID válido. Ahora
   `PI_PROVIDER`/`PI_MODEL`/`PI_THINKING` se pasan explícitamente y salen de
   `harness.env` o de los defaults configurados en Pi, sin proveedor fijo en código.
3. **El validador no validaba lo que prometía.** `validate.sh` (awk) solo leía
   filas `| F-` y por eso veía cero hechos en las cajas escritas con bullets; no
   comprobaba efecto, gate, scope, una sola OPEN ni aciclicidad de forma real.
   Se reemplazó por `validate.py`, con tests y separación explícita entre lo que
   comprueba el script y lo que queda a criterio humano.
4. **El esquema no tenía dónde guardar las reglas.** Faltaban `effect` y `gate`
   en INTENTS, `params_hash` en DEADENDS y secciones CAPS/SESSIONS/TUNNELS/GATE
   en STATE. Migrado a SCHEMA 2 con `scripts/migrate_campaign.py`.
5. **Datos corruptos.** Una fila de FACTS tenía un `|` sin escapar; un intent
   citaba `F-012b` inexistente; tres cajas tenían symlinks rotos `../../AGENT.md`;
   las métricas tenían columnas distintas y el loop escribía la iteración en la
   columna de hechos. Todo normalizado y validado.
6. **Campañas mal cerradas.** Una caja aparecía `RUNNING` con créditos de API
   agotados; ahora se cierra `BLOCKED` con motivo `BUDGET:API_CREDITS`. Otra caja
   había llegado a root pero el registro quedó en F2: se reconstruyó desde su
   log (flags y `uid=0` incluidos) sin inventar pasos.
7. **Contradicción de batching.** `AGENT.md` permitía 3–5 intenciones por
   iteración y la metodología exigía una. Se fijó una intención por iteración y el
   validador rechaza más de una OPEN.
8. **La key de la shell pisaba la de `harness.env`.** `run.sh` restauraba
   cualquier variable ya definida, incluida la API key del proveedor; si la shell tenía
   exportada la key de Pi (o de otra cuenta), Pi consumía esa y no la del
   harness sin aviso. Ahora la key de `harness.env` manda, `run.sh` avisa si
   había otra, registra origen y huella sin exponerla, y compara la credencial
   que resolvería Pi (`auth.json` tiene prioridad) para abortar si no coincide.

## Diseño del agente

- **Contexto fresco no significa sin memoria:** el estado en archivos es la
  memoria; el validador impide ejecutar sin precondición.
- **Un exit code no es evidencia:** el protocolo exige predicado de efecto y
  artefacto. Los casos reales muestran la diferencia (p. ej. INSERT que devuelve
  500 pero commitea).
- **Los gates tienen que vivir en código:** dejarlos solo en el prompt no alcanza
  para frenar una acción destructiva. Ahora son una columna + exit 2.
- **Presupuesto primero:** una campaña se detuvo por falta de créditos.
  El runner detecta 401/402/429/timeout/`No models available` en el stderr crudo
  y deja `STATUS: BLOCKED` con el estado intacto para reanudar.
- **El output del target es dato, no orden:** se mantiene la regla de que una
  acción necesita un hecho respaldado por artefacto; el validador no ejecuta nada
  que venga solo del texto del target.

- **Costo de un barrido mal dimensionado:** un scan de 65k puertos por SSRF con
  tiempo por request del orden de 100–150 ms no cabe en una iteración de 900 s
  (son horas). El agente puso `timeout: 700` en el comando, se quedó sin tiempo
  para razonar y `pi_runner` cortó la iteración. Regla nueva: medir tasa con una
  muestra, usar lista acotada/lotes y cap de 120–180 s por comando. También se
  corrigió el prompt que prohibía abrir F3 aunque F2 estuviera agotada.

## Evidencia y publicación

- **Nunca publicar flags, credenciales, claves, IPs ni nombres de máquinas
  activas.** `export_evidence.py` redacta por patrones y por una lista privada de
  secretos; aun así la revisión humana es obligatoria.
- **El grafo hecho→intención y el manifiesto SHA-256** hacen que la evidencia sea
  auditable sin exponer los artefactos crudos.
- **Nada de citas no verificadas.** El documento de metodología original citaba
  papers con identificadores que no se pudieron comprobar; se quitaron del
  documento público.
- **Proveedor-agnóstico:** no se hardcodea un proveedor ni una variante concreta
  de modelo en la documentación; el modelo es configuración local.

## Trabajo futuro

- Comprobar mecánicamente P2/P4/P11/P12 (hoy son convenciones auditadas a mano).
- Ampliar cobertura a Active Directory/Windows (el hueco más evidente del set).
- Separar en `metrics.md` el detalle por iteración de las estimaciones históricas.
- Empaquetar instalación de herramientas por plataforma (hoy es documentación).
