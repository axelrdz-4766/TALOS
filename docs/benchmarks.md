# Protocolo de benchmark A/B

Este documento describe `scripts/bench_suite.py` y cómo medir mejoras sin
engañarse con ruido, fugas entre brazos o métricas mezcladas.

## Por qué una corrida no decide nada

Las pasadas de un mismo agente con el mismo modelo pueden variar varios puntos
por azar: *Baselines Before Architecture* reporta 58/104 frente a 46/104 en dos
pasadas idénticas (oscilación de ~11,5 pp) y *StrixBench* observó rangos
similares. Por eso el runner repite cada target y empareja los brazos por
`(target, repeat)`.

## Preparación

1. Creá un `spec.json` **fuera del repo** (por ejemplo en `~/benchmarks/`).
   `--workdir` también debe estar fuera del repo; el runner aborta con exit 2
   si apunta adentro.
2. Declará al menos dos brazos con `env` de variables no secretas. Las claves
   que parecen credenciales (`API_KEY`, `SECRET`, `TOKEN`) se rechazan al
   validar el spec.
3. Usá IPs/hosts de laboratorio propios; en este documento van como
   `<IP_1>`, `<IP_2>`.

Ejemplo de `spec.json`:

```json
{
  "name": "comparacion-v1",
  "targets": [
    {"slug": "box-a", "ip": "<IP_1>"},
    {"slug": "box-b", "ip": "<IP_2>"}
  ],
  "repeats": 3,
  "budget_tokens": 10000000,
  "arms": [
    {"name": "base", "env": {"TALOS_PROOF_GATE": "enforce"}},
    {"name": "aggr8", "env": {"TALOS_PROOF_GATE": "enforce", "TALOS_AGGRESSIVE": "8"}}
  ],
  "order_mode": "paired-random",
  "order_seed": "talos-bench"
}
```

`max_iters`, `iter_timeout`, `run_timeout_s`, `thinking`, `yolo`, `v1`,
`reset_argv` y `branch_flag` son opcionales y tienen defaults seguros. Para
V1 oficial usá `"v1": true`: el preflight real rechaza brazos con
`TALOS_BRANCHES != 1`, alloy o stagnation model, de modo que el benchmark
oficial no puede contaminarse con esas variantes por accidente.

## Ejecución

```bash
python3 scripts/bench_suite.py run \
  --spec ~/benchmarks/bench.json \
  --workdir ~/benchmarks/run-2026-01
```

`--jobs` admite solo `1` de forma deliberada: dos brazos contra un laboratorio
compartido (o cuentas con rate limit) sesgan la comparación por carga. Si
tenés instancias locales realmente independientes, corré dos invocaciones
separadas con sus propios workdirs.

Por cada corrida se crea `runs/<id>/home` con `.pi/agent/` y se copian solo
`models.json`/`settings.json` de la configuración de Pi; el resto de `HOME`
(cachés de herramientas, potfiles, historiales) queda aislado y limpio. El
runner no lee `harness.env` en Python: `run.sh` lo carga desde el repo como
siempre. Las variables `TALOS_*` de perfil se limpian antes de aplicar
`arm.env`, así una variable exportada en tu shell no contamina un brazo.

`reset_argv` permite ejecutar un comando externo de reseteo del laboratorio
antes de cada corrida; se ejecuta como argv (sin shell) y sustituye `{ip}`. Un
fallo de reset cuenta como corrida fallida con clase `reset_failed`, sin
reintentos silenciosos.

Si se agota `run_timeout_s` o pulsás Ctrl-C, el runner mata el grupo de
procesos completo (`start_new_session` + `killpg`) para no dejar Pi o túneles
huérfanos.

## Orden y aislamiento

- `paired-random` (default) baraja los brazos dentro de cada bloque
  `(target, repeat)` con una semilla reproducible.
- `abba` alterna el orden de los brazos entre bloques pares e impares para
  cancelar deriva temporal lineal.
- El resultado se guarda en `<workdir>/bench-results.json` y el reporte en
  `<workdir>/BENCH_REPORT.md`. Regenerar el reporte desde el JSON no vuelve a
  ejecutar nada:

```bash
python3 scripts/bench_suite.py report --results ~/benchmarks/run-2026-01/bench-results.json
```

El reporte es determinista (sin timestamps variables): dos generaciones del
mismo JSON producen los mismos bytes.

## Scoring

`done_closed_ok` exige simultáneamente `STATUS: DONE`, `validate.py` con rc 0,
`proof_gate.evaluate(..., "enforce")` sin bloqueos, `loot/user.txt` y
`loot/root.txt` presentes con `mtime` dentro de la ventana de la corrida y
cero pistas. El scoring llama a la función pura `proof_gate.evaluate` **en
proceso**, nunca al CLI que muta el estado de la campaña.

Además se registran métricas secundarias: `user_flag_ok`, `root_flag_ok`,
`partial_progress`, fase alcanzada, `wall_seconds`, iteraciones, tokens
totales/entrada/salida/caché, USD reportado y tiempos a foothold/root cuando
hay hechos `PROOF:` verificables.

Las corridas que no se ejecutaron (por una interrupción o un aborto) se
rellenan como fallos planificados, por lo que `n_asignadas` siempre es
`targets × repeats` por brazo: el denominador estricto nunca se reduce a las
corridas que sí terminaron.

## Estadística y lectura

- **Tasa estricta principal**: `pass@1 medio` = media por target de la tasa de
  acierto por pasada; se muestra con desviación y IC bootstrap 95 %.
- **`pass@k unión`**: porcentaje de targets con al menos una pasada exitosa.
  Va en columna aparte y representa el coste de k pasadas, no el pass@1.
- **`k/k`**: porcentaje de targets donde todas las pasadas planificadas
  acertaron.
- **McNemar exacto bilateral**: para cada par de brazos se cuentan los pares
  discordantes `b` (A acierta, B falla) y `c` (B acierta, A falla). El p-valor
  no se ajusta por comparaciones múltiples: con muestras pequeñas usalo con
  cautela y reportá el tamaño del efecto.
- **Curva censurada por tokens**: `censored_pass_rates` evalúa
  `done_closed_ok and total_tokens <= cap` con denominador fijo. Es una
  aproximación post-hoc conservadora: nunca sobreestima el éxito dentro de un
  presupuesto, aunque no reconstruye el instante exacto en que se logró root.
- **Tasa ajustada**: la tabla secundaria excluye solo las clases de fallo de
  infraestructura predefinidas (`infra_integrity`, `target_unhealthy`,
  `llm_api_blocked`); no reemplaza a la tasa estricta.

Reportá también tokens totales y tokens hasta root cuando estén disponibles.
En nuestras corridas Pi puede informar `cost_usd=0` aunque consuma millones de
tokens: no dependas solo de USD.

## Anti-contaminación y anti-trampa

- Aislá `HOME` por corrida (lo hace el runner) para que un potfile o caché de
  una pasada no resuelva la siguiente.
- Verificá `mtime` de las flags y usá gates de `PROOF:`; un archivo
  `"success": true` sin efecto real no es un hallazgo.
- `bench_suite` no es un firewall de kernel. Para laboratorios locales armá
  una jaula (por ejemplo `bwrap`, contenedor o VM), flags dinámicas externas y
  egress limitado; para plataformas externas usá el marcador verificado de la
  plataforma. No automatices `sudo nft` desde TALOS: configurá el aislamiento
  de red del laboratorio fuera del harness.
- No mezcles corridas oficiales V1 (por ejemplo `aggressive=5`) con brazos
  experimentales (`aggressive=8`, alloy o ramas) en la misma fila oficial; el
  reporte incluye una columna `perfil` con el resumen no secreto de cada brazo
  para que la comparación quede explícita.

## Referencias

- *Baselines Before Architecture*, arXiv:2607.13085.
- *PentestGPT V2*, arXiv:2602.17622.
- *Every Model Cheats*, arXiv:2607.21763.
- *CTFusion*, arXiv:2605.11504.
- *StrixBench* y notas públicas de evaluación de agentes.
