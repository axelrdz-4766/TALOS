# Nota de auditoría y ofensiva — 2026-12

## 1. Auditoría de la corrida `stream`

La campaña cerró `DONE` con escalada a `uid=0` y dos flags. El expediente es
consistente: `loot/rootproof` muestra `uid=0(root)`, `loot/rootproof-ls.txt`
registra los ficheros y el SUID creados, y `loot/flags.txt` coincide con
`loot/root.txt`, `loot/user.txt`, `notes/root-verify.txt` y los hechos
`F-062`/`F-063`. La re-verificación fresca por SSH (`F-063`) se hizo como
`svc-infra`, leyendo las flags con `/usr/local/bin/rootbash -p`. No hay señal
de cierre falso.

Métricas del cierre: 25 iteraciones (24 ejecutadas y 1 rechazada por
validación), 564 llamadas, 51 hechos `VERIFIED` y 12 `FAILED`, 65 filas en
`FACTS.md` (63 hechos + 2 filas de gate), 23.387.378 tokens de stream, 0 USD
reportados. Tiempo activo 2h 20m 48s; *foothold* SSH a 1h 43m 56s y root a
~2h 18m–2h 20m según el hecho tomado.

### Cuello de botella medido

| hallazgo | magnitud | causa | estado |
| --- | --- | --- | --- |
| `recon_auto` fallaba en cada pasada | 15 huecos de ~122 s = **1.830 s (21,7 % del reloj)** | `TALOS_RECON_AUTO_RPS` se pasaba como pausa en segundos a `edge-probe --rate`; con 2.0 y 33 rutas dormía 66 s, por encima del tope de 60 s. El fallo no se marcaba como visto y se repetía | corregido: RPS reales, timeout por catálogo, cooldown de error |
| Exploración del puerto 33881 | ~39 min de F3 antes de encontrar el vhost de base de datos | el puerto cerraba en ~0,1 s sin banner; se probaron 32 handshakes y 15 protocolos | regla: máximo 2 intentos y pivotar a vhost/proceso |
| XXE en ingesta asíncrona | descubierto ~39 min después del primer negativo | el endpoint respondía 202 y el parser real era otro worker | playbook `async-pipeline.md` y P21 |
| Fase F3/F4/F6 | ~1.950 s cada una, 7 iteraciones por fase | tres tercios casi iguales: descubrimiento, enumeración y post-explotación | palancas abajo |
| Falsos positivos de scope | 2 llamadas bloqueadas por `10.x.x.x$p` | el parser de URL interpretaba una variable de shell como hostname | corregido en `bash-guard.ts` |
| Falsos rechazos de vhost | 3 entradas en `scope-rejections.jsonl` | el host no resolvía por DNS y no estaba anclado al dominio declarado; el agente siguió usando `Host`/Python | pendiente de política explícita; no bloqueó el resultado |

Con el arreglo de `recon_auto`, el mismo recorrido habría ahorrado unos
30,5 minutos de reloj (root estimado cerca de 1h 50m, sin cambiar el resto de
la cadena). El `ANALYSIS.md` generado por la corrida reporta 24 iteraciones
ejecutadas porque separa la fila rechazada; no es una pérdida de datos. La
afirmación “65 hechos” incluye las dos filas de gate; conviene leer
`65 filas / 63 hechos`.

### Lectura de la cadena

La cadena real fue: redirect HTTP → vhost del gateway → heapdump con
credencial H2 → reuso en ClickHouse → XXE en el validador downstream →
lectura de la configuración de Kafka → reuso de password en SSH → unidad root
que ejecuta un formatter en `user_files` → captura de la password de
`clickhouse-client` en argv → escritura FILE → root. Es una cadena de cinco
saltos con dos reusos de credencial y un abuso de proceso periódico root. No
hubo exploit de kernel: el vector fue configuración y confianza entre
servicios.

## 2. Qué es ARTEX hoy

ARTEX es una plataforma de pentesting autónomo autoalojada (Go + PostgreSQL +
UI Next.js) publicada en GitHub en 2026 por el alias Autumn-27 y mantenida por
la comunidad `BaaRai`. Su README describe: grafo de activos y grafo de
exploración enlazados por anclas, planner que reparte `intents`, workers que
ejecutan herramientas reales y escriben hallazgos, todolist durable con
prerrequisitos, búsqueda de trazas entre workers, proxy MITM de grabación,
extensión de navegador, aprobaciones por argv/regex, presupuesto de
tokens/turnos, *noise governor*, frontera de salida no confiable, ledger de
cobertura, reintentos de verificación y soporte MCP/skills. La lista de
herramientas que menciona Microsoft incluye nmap, netcat, curl, Playwright,
sqlmap, hydra/medusa/ncrack, nuclei, nikto, ffuf/gobuster, Metasploit, john y
hashcat; las capacidades observadas incluyen fuerza bruta y spraying,
exfiltración de datos, web shells, Kerberoasting, reuso de credenciales y
abuso de identidad cloud.

El punto crítico no es una técnica nueva: es **velocidad, paralelismo y
persistencia de la cadena**. Microsoft describe agentes que reintentan
variantes “a velocidad de máquina” y que, tras comprometer una credencial,
despachan otros agentes para la siguiente etapa. La alerta del FBI (13-11-2026)
habla de intrusiones “desde el objetivo inicial hasta acceso privilegiado en
menos de tres horas”, de más de 1.600 consolas expuestas (Censys) y de uso en
finanzas, gobierno, tecnología, defensa, semiconductores, energía, salud,
manufactura, telecomunicaciones y legal. The Record y Xataka atribuyen su uso
a ataques a entidades financieras de Corea del Sur y Japón, y Microsoft lo
vincula a la cadena de suministro de ConnectWise; la Comisión Europea informó
un ciberataque en el que CERT-EU habría identificado ARTEX. Amazon reportó
campañas de robo de credenciales para pagar inferencia y de *deepfake* en KYC
de intercambios. Son reportes externos, no una atribución propia de TALOS.

### TALOS frente a ARTEX

El plan [`plan-artex-talos.md`](plan-artex-talos.md) ya cerró la disciplina
que TALOS necesitaba: presupuesto de campaña, frontera no confiable, gates de
scope, ledger de activos, cobertura, memoria de trazas, failover de modelos,
sandbox opcional y planner/worker secuencial. Lo que queda es **ejecución
ofensiva profunda en Windows/AD y cloud**, y **paralelismo real sólo cuando
las métricas lo pidan**.

Gaps concretos observados en esta revisión:

1. La pila Windows/AD no estaba instalada en el host (faltaban certipy,
   BloodHound, ldapdomaindump y el pack de GUI); `cred_test.py` sólo prueba
   SSH y HTTP, no SMB/WinRM/RDP/LDAP.
2. El fallo de RDP de una caja Windows anterior fue de **GUI y transferencia**,
   no de autorización: TALOS abría una ventana que no podía leer. La salida es
   usar el cliente RDP headless de NetExec y, si hace falta GUI, leer la salida
   por disco compartido/fichero, no por OCR.
3. No había un playbook operativo para Windows/AD ni para identidad cloud; el
   agente improvisaba.
4. El fallo de `recon_auto` y el falso positivo de `$p` costaban tiempo real.

## 3. Lazarus y el ecosistema norcoreano

MITRE ATT&CK identifica a Lazarus Group (G0032; alias Labyrinth Chollima,
HIDDEN COBRA, Guardians of Peace, ZINC, NICKEL ACADEMY, Diamond Sleet) como
un actor norcoreano vinculado a la Reconnaissance General Bureau, activo desde
2009 y responsable de operaciones como Sony Pictures (2014) y Operation Dream
Job. Su patrón documentado incluye ingeniería social con lures de empleo,
PowerShell/VBS/WMI, tareas programadas, componentes IIS, firmas de código,
movimiento lateral por RDP y shares administrativos SMB, SSH, cuentas
válidas, volcado de SAM y *pass-the-hash*. No es un único grupo: Microsoft
describe un ecosistema (Jade, Onyx, Pearl, Coral, Sapphire, Emerald, Jasper y
Diamond Sleet) con objetivos de ingresos, inteligencia y, en algunos casos,
sabotaje.

La novedad 2026 es la adopción de IA: Microsoft observó a Onyx Sleet y Pearl
Sleet usando ARTEX desde fines de octubre de 2026, y a Jade Sleet operando
varias empresas pantalla en una semana, a Onyx generando decenas de PDFs
personalizados por minuto y a Coral troyanizando repositorios privados de
GitHub. La conclusión de Microsoft es que estas operaciones **siguen siendo
dirigidas por humanos**; la IA acelera reconocimiento, señuelos, desarrollo y
reintentos, pero el objetivo y la decisión siguen siendo del operador. Esa es
exactamente la frontera que TALOS debe respetar: autonomía para ejecutar y
reintentar, evidencia para cerrar y un humano para cambiar el alcance.

## 4. Integrado en este cambio

- `scripts/recon_pass.py`: RPS reales, timeout proporcional al catálogo,
  cooldown de errores y detección de “todos los probes fallaron”. Elimina el
  desperdicio de dos minutos por iteración en bases caídas.
- `framework/extensions/bash-guard.ts`: deja de bloquear URLs con variables de
  shell (`$p`) como si fueran hosts fuera de alcance.
- `scripts/install-tools.sh --pack win`: NetExec, Evil-WinRM, Impacket,
  certipy, BloodHound, ldapdomaindump, kerbrute y dependencias opcionales de
  GUI/RDP con `--system`.
- `tools/argv-secret`: muestreo de `/proc/*/cmdline` para capturar passwords
  en argv de timers root, con redacción en stdout y fichero 0600.
- Playbooks nuevos: `async-pipeline.md`, `windows-ad.md`, `cloud-identity.md`.
- Metodología P17/P17b (RDP headless primero), P21 (pipeline asíncrono) y P22
  (secretos en argv); `AGENT.md` y `herramientas.md` actualizados.

## 5. Siguientes palancas

1. **Windows/AD**: extender `cred_test.py` a SMB/WinRM/RDP/LDAP con la política
   de lockout ya existente y un `nxc` sin contraseña en argv; validar con una
   caja Windows real.
2. **RDP sin GUI**: usar `nxc rdp -x/-X` y, si el canal de ficheros está caído,
   transferir por chunks base64 verificados por hash en lugar de OCR.
3. **Paralelismo**: medir si `--branches` reduce tiempo a foothold sin aumentar
   tasa de fallos; no convertirlo en default sin números.
4. **Cloud**: convertir `cloud-identity.md` en un flujo con detección de
   metadata y permisos, similar a `ad_graph` para AD.
5. **Captura de tráfico**: evaluar un proxy de grabación opt-in, pero sólo si
   `http-record` no basta para la evidencia; no copiar el MITM completo.

## 6. Fuentes

- ARTEX, README y arquitectura: <https://github.com/BaaRai/ARTEX>
- Microsoft Security Blog, “What defenders need to know about ARTEX” (2026-11-25): <https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/>
- Microsoft Security Blog, “Tracking AI adoption in North Korean threat actor tradecraft” (2026-10-29): <https://www.microsoft.com/en-us/security/blog/2026/10/29/tracking-ai-adoption-in-north-korean-threat-actor-tradecraft/>
- The Record, “FBI flash alert” sobre ARTEX (2026-11-13): <https://therecord.media/artex-ai-tool-fbi-flash-alert>
- Xataka, “Qué es Artex…” (2026-11-23): <https://www.xataka.com/seguridad/que-artex-herramienta-ia-que-busca-fallos-seguridad-sola-que-preocupa-a-empresas-gobiernos>
- MITRE ATT&CK, Lazarus Group (G0032): <https://attack.mitre.org/groups/G0032/>
