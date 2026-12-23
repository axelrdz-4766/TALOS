# case-07 — resumen curado

- **Estado:** DONE (13 hechos VERIFIED; 2 intenciones DONE, 1 DROPPED).
- **Superficie:** web con API de invitaciones y VPN.
- **Cadena:** el endpoint de invitación se decodifica (ROT13/base64) y permite
  registrarse → broken access control en `PUT` de settings permite ponerse rol
  admin → RCE por inyección en el campo `username` de la generación de VPN →
  `.env` con credenciales de SSH → usuario admin → kernel vulnerable a
  CVE-2023-0386 (OverlayFS/FUSE) → root. Se descartó antes una variante
  GameOver(lay) porque el kernel mainline no tenía el parche SAUCE.
- **Lección:** deduplicar por primitiva y no por vector: el primer exploit de
  kernel falló, el segundo (otro primitivo) funcionó.
