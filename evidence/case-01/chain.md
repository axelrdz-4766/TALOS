# case-01 — resumen curado

- **Estado:** DONE (6 hechos VERIFIED; registro reconstruido desde `logs/2026-11-27.log`).
- **Superficie:** 21/ftp, 22/ssh, 80/http.
- **Cadena:** el dashboard web expone páginas de estado y capturas; una captura
  descargada filtraba credenciales FTP. Con esa cuenta se entra por SSH
  (`uid=1001`) y se lee `user.txt`. La escalada viene de un intérprete con la
  capability `cap_setuid`, que permite llegar a `uid=0` y leer `root.txt`.
- **Por qué es interesante:** el fallo no era del servicio FTP sino del panel que
  servía las capturas; la enumeración inicial lo mostró como "solo un dashboard".
- **Dato de integridad:** la campaña original se cortó en F2 y no registró
  F3–F9; los hechos F-003..F-006 se reconstruyeron con el log como artefacto.
