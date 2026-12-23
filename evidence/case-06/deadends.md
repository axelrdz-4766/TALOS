| ID | primitiva | params_hash | motivo | fase | fecha | cambio |
| --- | --- | --- | --- | --- | --- | --- |
| D-001 | WinRM con KioskUser | — | SEMANTICO/PERMISO: credencial válida rechazada en 5985 | F2 | 2026-11-30 | no insistir; usar RDP |
| D-002 | parseo de imagen en upload | — | SEMANTICO: png/svg inválidos devueltos sin conversión ni error | F2 | 2026-11-30 | tratar upload como file-write plano |
| D-003 | drive redirection \\tsclient | — | TRANSPORTE: /drive aceptado pero \\tsclient no existe en la sesion | F5 | 2026-11-30 | transferir por base64 pegado/typed |
| D-004 | PowerShell iwr/WebClient desde target a <operator-ip>:8000 | — | TRANSPORTE: GET llega pero la respuesta no; sin DNS de internet | F6 | 2026-11-30 | base64 por consola |
| D-005 | egress TCP del target al atacante (80/443/8000) | — | TRANSPORTE: ICMP True, TCP False en los tres puertos (probe-egress.ps1) | F5 | 2026-12-01 | usar base64 por consola o peldaños locales |
