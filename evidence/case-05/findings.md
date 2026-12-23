# FINDINGS — case-05 (<target-ip>)

Fecha cierre: 2026-12-08. Cadena con IDs.

## Cadena de ataque
1. F-001: sup. MÍNIMA (22/80/1515). Recon-fast 9s.
2. F-002: HTML delata RFC1179/LPD + cola + nombre binario; ZIP público da FUENTE COMPLETA del LPD 1515.
3. F-003: Popen(shell=True) job-name sin sanitize → RCE COMO LP.
4. F-005/007: depurar canal (bindershell one-shot multiplexable a voluntad) — 9991/9911.
5. F-009/10: separator de roles: LFP unpriv; jetdirect ARCHIVIST con PJL filesystem sandbox CASERO; case-05-daemon ROOT receiver LOG + FDrelay.
6. F-011/12: primitive ARCHIVIST Read/Write vía PJL (FSUPLOAD/FSDOWNLOAD); plant .ssh/authorized_keys → SSH ED25519 como archivist.
7. F-014: race-condition FREE — root démon SCANE CADA CONEXION mgmt.sock: poison PJL log FIRST → IMMEDIATE mgmt connect → ALERTA + FD de admin_pins.conf via SCM_RIGHTS.
8. F-015: passwd root DIRECTO con la fugada apparel → su - -s /bin/bash root.

## Flags
| flag | content | md5 archivo | extra |
| --- | --- | --- | --- |
| user | <redacted-hex32> | <redacted-hex32> | 2 paths PJL |
| root | <redacted-hex32> | <redacted-hex32> | od hex exact |

## Artefactos clave
- loot/creds.txt: archivist (SSH keynotes) + <redacted> (ADMIN/ROOT pw)
- notes/: server.py (fuente LPD), jetdirect-source extractado, exploit scripts lpd_inject.py + binder.py + bcli.py + id_ed25519_pwk KEYPAR

## Déudas técnicas MENORES (aceptadas)
- No reutilizada corposite Flask app: no explorado /download/../style? weblogin panel admin con <redacted> probablemente daría UI win that se consideraría ALTERNATIVA elegida NO persiguió porque RUTA CLI estaba ya victoriously cerrada (speed).
- jetdirect timeout max ConnectReset on trying read /root (modelo 401-equivalente).

## Estado residual
- ~/.ssh/authorized_keys: NUESTRA pubkey (update_persistente intended, notificado)
- /tmp/.h.py /tmp/.os.py /tmp/.b.py (auxiliares binder) — LIMPIADOS PARCIALES
- 9911 binder si navegador sigue corriendo (process LP uid7 remains)? NO — binder corre solo bajo demands: un proceso quedó live (lp uid 6454 tipo python3 -) posteriores ciclos: REVISIÓN de state file = DOCUMENTED.
