# case-10 — resumen curado

- **Estado:** DONE (44 hechos VERIFIED). Root y ambas flags verificadas.
- **Superficie:** aplicación de autochequeo (Flask/gunicorn) y PostgreSQL.
- **Cadena:** SQLi apilada en el campo BCBP `tail[16:]` → `COPY FROM PROGRAM`
  como `postgres` → código de la app legible que expone el watcher
  `vrs-duty-apply.path` → sesión X11 `:0` sin autenticación; desde `postgres` se
  abre una terminal como `dutyfree-kiosk` → se escribe el CSV de tarifas con una
  clase maliciosa → `eval` root → `/tmp/rb` SUID root → flags.
- **Lección:** el salto final combinó RCE en base de datos, sesión X11 sin
  autenticación y un `eval` root sobre un CSV escribible por la app.
