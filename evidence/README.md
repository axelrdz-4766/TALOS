# Evidence

Exports sanitizados de campañas reales ejecutadas con este harness sobre
máquinas de laboratorio (Hack The Box). Cada carpeta es autocontenida y
trae su `MANIFEST.sha256`.

| caso | estado | fase | VERIFIED | intents DONE | intents DROPPED |
| --- | --- | --- | --- | --- | --- |
| [case-01](case-01/README.md) | DONE | F9 | 6 | 6 | 0 |
| [case-02](case-02/README.md) | DONE | F8 → F9 (objetivo cumplido, cierre) | 11 | 9 | 1 |
| [case-03](case-03/README.md) | DONE | F9 | 13 | 14 | 0 |
| [case-04](case-04/README.md) | DONE | F9 | 22 | 13 | 0 |
| [case-05](case-05/README.md) | DONE | F9 cerrado | 15 | 9 | 0 |
| [case-06](case-06/README.md) | DONE | F8-DONE | 14 | 4 | 0 |
| [case-07](case-07/README.md) | DONE | F9 | 13 | 2 | 1 |
| [case-08](case-08/README.md) | DONE | F9 | 48 | 69 | 1 |
| [case-09](case-09/README.md) | DONE | F9 | 28 | 20 | 0 |
| [case-10](case-10/README.md) | DONE | F9 | 44 | 31 | 1 |
| [case-11](case-11/README.md) | DONE | F9 | 39 | 23 | 0 |
| [case-12](case-12/README.md) | DONE | F9 | 51 | 25 | 2 |
| [case-13](case-13/README.md) | RUNNING | F6 | 60 | 43 | 1 |

## Qué se redactó

Nombres de máquina, IPs, hostnames `.htb`, e-mails, flags/hashes de 32+
hex, hashes bcrypt, JWT/API keys, bloques de clave privada, asignaciones de
password y pares usuario:password. El mapeo caso→máquina se guarda en
privado y se publica cuando la máquina esté retirada.

## Verificar integridad

```bash
scripts/verify-evidence.sh
```

Los artefactos crudos (logs, loot, capturas) permanecen en la carpeta
privada de campañas; los hechos de cada caso citan su ruta. No se publican
flags ni soluciones paso a paso de máquinas activas.
