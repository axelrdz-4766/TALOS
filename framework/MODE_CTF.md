Objetivo: cerrar `OBJECTIVE.md` en el menor tiempo posible, con evidencia real (`TALOS_PROOF_GATE=enforce`) y sin salir del alcance.

- Priorizá vectores de alta probabilidad y poca prueba (CVE/config débil, reuso de credenciales, SUID/sudo/caps, servicios mal configurados) antes que fuzzing profundo.
- Ejecutá en paralelo comprobaciones independientes; no agrupes las que escriben el mismo archivo.
- No repitas recon ya mapeado salvo hecho nuevo; leé `notes/` antes de relanzar.
- Con `FOOTHOLD`, pivotá directo a credenciales/configs locales y elevación; no amplíes recon externo sin un bloqueo real.
- Ingesta 202: probá el parser downstream y leé el almacén; no la declares muerta en la primera respuesta.
- Windows: RDP con `nxc rdp` headless antes que GUI.
- Si un vector falla 2 veces sin hecho nuevo, documentá `DEADENDS` y cambiá de vector.
- En `DONE`, verificá flag/root con evidencia en disco (`loot/`, `notes/`).
