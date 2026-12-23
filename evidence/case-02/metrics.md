# METRICS

| iter | fase | intents_abiertas | intents_dropped | hechos_VERIFIED | llamadas | rechazos | seg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | F1 | 3 | 0 | 5 | ~5 | 0 | — |
| 2 | F2-F4 | 3 | 1 | 4 | ~8 | 0 | — |
| 3 | F6-F8 | 4 | 0 | 5 | ~6 | 0 | — |

## Cierre
| métrica | valor |
| --- | --- |
| tiempo a foothold | ~18 min (16:30) |
| tiempo a root | ~22 min (16:37) |
| llamadas totales | ~19 |
| llamadas por hecho VERIFIED | ~1.4 (14 hechos / 19 llamadas) |
| rechazos de precondición | 0 |
| DROPPED por fase | F2: 1 (creds default, I-004) |
| DROPPED por clase de fallo | SEMANTICO: 1 (sin señal en login page) |
| peldaños usados por primitiva | exec: 1 (directo); archivos: 1 (no hubo transferencia outbound) |
| flags obtenidos | 2 (user + root) |

## Cronología real (2026-12-08)

| hito | hora | delta |
| --- | --- | --- |
| F1 nmap -p- | 16:15–16:16 | 1 min |
| F2 fingerprint FreePBX 16.0.40.7 | 16:16–16:19 | 3 min |
| F2 enum extra (paths, /ucp muerto, creds default) | 16:19–16:27 | 8 min |
| F3/F4 mapeo CVE + SQLi read-only | 16:27–16:30 | 3 min |
| F5 foothold webshell (incl. espera cron ~60s) | 16:30–16:33 | 3 min |
| F6 privesc euid=0 (incl. 30s timing incron) | 16:33–16:37 | 4 min |
| F8 flags + triple vía + rollback | 16:37–16:42 | 5 min |

Total punta a punta: ~27 min (foothold ~18 min, root ~22 min).
Pausas humanas entre iteraciones excluidas del cómputo interno.

## Post-mortem / mejoras para próxima caja

Tiempo recuperable estimado: ~12 min (27 → ~15 min):

1. Wordlists: /usr/share/seclists no existe; el enum de paths fue 20 curls manuales (~6 min). FIX: instalar seclists o fijar wordlist default en herramientas.md. Enum queda en ~1 min.
2. /ucp consumió 3 timeouts (~4 min) antes de clasificarse. FIX: aplicar P9 estricto — 2 timeouts sin movimiento = dead end inmediato con clase TIMEOUT.
3. Versionado temprano: load_version=16.0.40.7 estaba visible en el minuto 3; el searchsploit pudo lanzarse antes de enumeratear rutas. FIX: en F2, grep de versión en primer GET y searchsploit en paralelo con el enum.
4. Robo de credenciales DB (/etc/freepbx.conf) siendo root: pendiente, no afectó flags pero dejó creds.txt incompleto.
5. Delays estructurales no comprimibles: espera cron (~60s) + timing incron (~30s) ≈ 1.5 min fijos.

Referencia de mercado: top player de la caja resolvió en ~4 min. Gap principal vs ese run: enumerable + explota la misma CVE sin validar read-only (F-006) y probablemente con shell interactiva inmediata (pwncat) en lugar de webshell polling. Validación read-only nos costó ~2 min adicionales: es precio del protocolo (sin VER/gate no se muta), negociable solo con AUTONOMY high.
