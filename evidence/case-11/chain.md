# case-11 — resumen curado

- **Estado:** DONE (39 hechos VERIFIED). Root y ambas flags verificadas.
- **Superficie:** API de saves en Lua, MySQL, leaderboard Jinja2 y actualizador
  de firmware con `incron`.
- **Cadena:** deserialización Lua sin sandbox en `/api/saves/flapital` → RCE
  `www-data` → `INSERT` en la tabla `leaderboard` → SSTI Jinja2 en
  `fs-leaderboard` (uid 987) → escritura en `incoming/` → SHA-512
  length-extension sobre el manifest firmado → `post_install` ejecutado por root
  → flags.
- **Lección:** la parte difícil fue encadenar tres servicios (Lua → MySQL →
  SSTI) y después romper una verificación propia con length-extension.
