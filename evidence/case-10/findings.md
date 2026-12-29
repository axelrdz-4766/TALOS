# FINDINGS — <target-ip> (case-10 / dutyfree-kiosk7)

## Hallazgos

| ID | Hallazgo | Severidad | Evidencia |
|----|----------|-----------|-----------|
| H-01 | SQLi stacked en BCBP `raw` tail[16:] (`');<SQL>;--`) en POST /checkout/boarding-pass/verify | Crítica | notes/i023-out.txt, E-0023/E-0024/E-0025 |
| H-02 | Ejecución de comandos como postgres (uid=114) vía `COPY FROM PROGRAM` (rol con pg_execute_server_program) | Crítica | notes/i023b-out.txt, E-0025 |
| H-03 | Config app world-readable `/opt/vrs/airsnacksdf/dcs_bridge/*.py`; creds roles.sql airsnacks_app:airsnacks | Alta | notes/i026-src.txt |
| H-04 | vrs-duty-apply.path/oneshot root ejecuta `apply-duty-rates.sh` que hace `eval "${tax_class}=${duty_pct}"` con tax_class del CSV sin validar | Crítica | notes/i026-out.txt, notes/i027-out.txt |
| H-05 | CSV `/opt/vrs/data/duty-rates.csv` escribible por grupo pos-ops (dutyfree-kiosk) | Alta | notes/i032-out.txt, notes/i034-out.txt |
| H-06 | X11 :0 sin autenticación accesible desde postgres; sesión Openbox/Firefox de dutyfree-kiosk | Alta | notes/i033-out.txt, notes/i034-out.txt |
| H-07 | Pivot X11: iconificar Firefox, root-menu Openbox -> Terminal emulator (lxterm/xterm) como dutyfree-kiosk, escribir CSV con inyección eval -> vrs-duty-apply root crea `/tmp/rb` SUID root | Crítica | notes/i035-out.txt |
| H-08 | Flags leídas como root | Crítica | notes/i035-out.txt, loot/root.txt, loot/user.txt |

## Flags

- user.txt: `<redacted-hex32>` (md5 <redacted-hex32>) — ~/user.txt
- root.txt: `<redacted-hex32>` (md5 <redacted-hex32>) — /root/root.txt

## Cadena

1. F-001: target <target-ip>, app HTTPS AirSnacks Self-Checkout (Flask/gunicorn tras nginx).
2. F-031/F-032: SQLi stacked en el campo BCBP tail[16:] (`');<SQL>;--`) del endpoint `/checkout/boarding-pass/verify`.
3. F-032/F-033: `COPY FROM PROGRAM` como usuario postgres (uid=114) → RCE en host dutyfree-kiosk7. Exfil por `t_exfil` y lectura error-based.
4. F-037/F-038/F-039: código app world-readable revela `vrs-duty-apply.path` (PathModified=/opt/vrs/data/duty-rates.csv) → service oneshot root que ejecuta `/opt/vrs/bin/apply-duty-rates.sh` con `eval "${tax_class}=${duty_pct}"` sin validar tax_class.
5. F-040/F-045/F-046: dutyfree-kiosk pertenece a pos-ops y puede escribir el CSV; sesión gráfica X11 :0 de dutyfree-kiosk sin auth (X.Org, Openbox + Firefox fullscreen).
6. F-046 → I-032: desde postgres conectado a DISPLAY=:0, XTEST/EWMH iconifica Firefox, abre root-menu de Openbox y lanza Terminal emulator (`x-terminal-emulator` → lxterm/xterm) como dutyfree-kiosk. En esa terminal se escribe `/opt/vrs/data/duty-rates.csv` con tax_class malicioso:
   `X=$(rm -f /tmp/rb;cp /bin/bash /tmp/rb;chown root:root /tmp/rb;chmod 4755 /tmp/rb;true);SPIRITS`
   que al evaluarse como root ejecuta la sustitución de comandos y deja `/tmp/rb` SUID root (`-rwsr-xr-x root:root`).
7. Root: `/tmp/rb -p -c 'id'` → `uid=114(postgres) ... euid=0(root)`; lectura de `/root/root.txt` y `~/user.txt` con md5.
