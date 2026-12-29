# case-04 — resumen curado

- **Estado:** DONE en época 2 (22 hechos VERIFIED). La época 1 había quedado
  `BLOCKED` en F6 por créditos de API, sin root.
- **Superficie:** correo (IMAP/POP/webmail), NFS de onboarding y OpenSTAManager
  2.9.8; en la época 2, OliveTin local.
- **Cadena:** export NFS con un PDF de onboarding → credenciales reutilizadas
  en buzones → admin de OpenSTAManager → race de subida de un módulo → webshell
  como `www-data` → `su - haris` → flag de usuario → OliveTin 3000.10.0 en
  loopback (invitados) → acción `backup_database` con inyección en `db_pass` →
  `uid=0` → flag de root.
- **Cierre:** la campaña se reanudó en una segunda época y completó el objetivo.
- **Lección:** el bloqueo era de presupuesto, no técnico; la reanudación con
  contexto limpio permitió retomar desde el foothold y cerrar la cadena.
