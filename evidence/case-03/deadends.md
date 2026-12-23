# DEADENDS

| ID | primitiva | params_hash | motivo | fase | fecha | cambio |
| --- | --- | --- | --- | --- | --- | --- |
| I-004 | vhost fuzzing | — | todos los Host dan 401 idéntico | F2 | 2026-11-27 20:38:12 | sin diferenciación |
| I-006 | ffuf rutas sin auth | — | 0 matches distintos de 401/404 | F2 | 2026-11-27 20:38:12 | rutas existen pero todo 401 |
| I-008 | sshpass SSHole | — | no reintenta 2do prompt | F4 | 2026-11-27 20:38:12 | paramiko sí |
| I-009 | barrido user/long SSHole | — | solo alpine, ya hallado | F4 | 2026-11-27 20:38:12 | — |
| I-018 | plant .tar sin comprimir | — | deploy 500 intermitente | F5 | 2026-11-27 20:38:12 | plant .tar.gz estable |
| I-019 | connect directo a tun0 | — | TCP entrante filtrado (solo ICMP) | F5 | 2026-11-27 20:38:12 | túnel ssh -R + relay nc |
| I-020 | SSH root por clave en host | — | PermitRootLogin no en sshd contenedor | F5 | 2026-11-27 20:38:12 | clave en bob |
