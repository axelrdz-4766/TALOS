# case-08 — resumen curado

- **Estado:** DONE (48 hechos VERIFIED). Root y ambas flags verificadas.
- **Superficie:** aplicación web con validador de URLs, notebook Python interno
  y SSH.
- **Cadena:** SSRF en `/api/validate` con bypass del filtro de loopback →
  descubrimiento de marimo 0.20.4 en el loopback → CVE-2026-39987 pre-auth por
  WebSocket `/terminal/ws` → shell como `marimo` → flag de usuario →
  CVE-2026-41651 (`pack2theroot`, PackageKit) en la misma conexión D-Bus →
  `/tmp/.suid_bash` SUID root → flag de root.
- **Lección:** el SSRF se abrió con representaciones IPv4 alternativas; el root
  exigió repetir un TOCTOU de PackageKit en la misma conexión D-Bus tras un
  primer intento sin efecto.
