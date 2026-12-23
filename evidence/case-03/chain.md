# case-03 — resumen curado

- **Estado:** DONE (13 hechos VERIFIED; 14 intenciones DONE).
- **Superficie:** SSH con un comportamiento raro de autenticación y una web con
  Basic auth.
- **Cadena:** fallo de autenticación SSH que se resuelve reintentando la misma
  password en el mismo transporte → acceso a un contenedor Alpine → credenciales
  guardadas en `logins.json` de Firefox → usuario del host → API de Docker
  expuesta (versión vulnerable a CVE-2026-41567) → se sube un `tar` con un `xz`
  troyano → ejecución como root del host. El canal de salida fue un túnel
  `ssh -R` más un relay `busybox nc`.
- **Lección:** el egress TCP entrante estaba filtrado; subir de peldaño en la
  escalera de canales (P3) valió más que insistir con el puerto. Los artefactos
  de persistencia quedaron documentados para rollback.
