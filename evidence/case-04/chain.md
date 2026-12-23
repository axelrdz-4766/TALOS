# case-04 — resumen curado

- **Estado:** BLOCKED en F6 (11 hechos VERIFIED, 6 intenciones DONE). Sin root.
- **Superficie:** correo (IMAP/POP/webmail), NFS y una app de gestión de
  soporte (OpenSTAManager 2.9.8).
- **Cadena:** export NFS con un PDF de onboarding → credenciales reutilizadas
  en buzones → acceso admin a la app → race de subida de un módulo → webshell
  como `www-data` → volcado de MySQL/DSN y enumeración de `/home` y servicios
  internos. El intento de crack de un hash bcrypt sin GPU no prosperó.
- **Cierre:** la API se quedó sin créditos; la campaña se cerró `BLOCKED` con
  `BUDGET:API_CREDITS` y la pregunta concreta en `NEXT`. No se presenta como
  resuelta.
- **Lección:** presupuesto y reanudación deben ser parte del runner; hoy lo son.
