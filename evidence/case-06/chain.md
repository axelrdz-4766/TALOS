# case-06 — resumen curado

- **Estado:** DONE (14 hechos VERIFIED; 2 h 10 min). La flag de usuario fue
  marcada por la plataforma como no válida; se anotó sin ocultarlo.
- **Superficie:** Windows con kiosco RDP, WinRM y una app HTTP en 8443.
- **Cadena:** la app filtra un serial que se usa como contraseña → dashboard
  muestra usuario/clave del kiosco → RDP abre un shell restringido → escape por
  apagado del escáner por API + diálogo de error + Edge `Ctrl+O` → `cmd.exe` →
  credenciales MySQL en un `.bat` → DLL UDF en `plugin_dir` escribible por
  Authenticated Users → `sys_eval` → `SYSTEM`.
- **Lección:** el cuello fue la transferencia: `\tsclient` y el egress TCP
  estaban caídos; se subió a base64 por consola con verificación md5 por bloque.
