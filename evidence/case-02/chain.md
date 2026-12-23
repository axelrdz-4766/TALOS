# case-02 — resumen curado

- **Estado:** DONE (11 hechos VERIFIED; 9 intenciones DONE, 1 DROPPED).
- **Superficie:** SSH y Apache; la app se presenta como consola de administración
  de telefonía (FreePBX 16.0.40.7) bajo un vhost.
- **Cadena:** fingerprint de versión → CVE-2025-57819 (SQLi en el endpoint AJAX
  de administración) → INSERT en la tabla de cron que planta una webshell →
  ejecución como usuario del servicio → privesc por una configuración que un
  proceso root relee por incron → bash SUID → root. Flags con doble vía.
- **Control de proceso:** el exploit requirió gate (webshell + escritura en
  docroot + privesc); se aprobó una clase con rollback y se restauró el archivo
  de configuración al baseline (md5 verificado).
- **Lección:** dos esperas duras (~60 s cron, ~30 s incron) y el INSERT devuelve
  500 aunque commitee: el éxito se probó por efecto, no por código HTTP.
