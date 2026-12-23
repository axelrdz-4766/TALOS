# case-05 — resumen curado

- **Estado:** DONE (15 hechos VERIFIED; 9 intenciones DONE).
- **Superficie:** web mínima de archivo/impresión, SSH y un LPD custom en 1515.
- **Cadena:** un ZIP público de la web trae el código fuente del servicio; el
  `job-name` del LPD llega a `Popen(shell=True)` sin sanitizar → RCE como usuario
  de impresión → por el protocolo PJL de una pseudo-impresora se escapa del
  sandbox de archivos → se planta `authorized_keys` para entrar como archivist →
  un daemon root monitorea logs y entrega FDs de configuración por `SCM_RIGHTS`
  → password de administrador → root. Flags con doble vía vía PJL y hex.
- **Lección:** el binder one-shot que devuelve stdout por comando terminado en
  NUL evitó el ciclo "inyectar–esperar–leer log" y redujo las iteraciones.
