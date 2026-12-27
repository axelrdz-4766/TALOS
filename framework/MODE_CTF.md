Objetivo: cerrar los objetivos de `OBJECTIVE.md` en el menor tiempo posible, con evidencia real (`TALOS_PROOF_GATE=enforce`) y sin salir del alcance.

- Priorizá vectores de alta probabilidad y poca prueba (versiones→CVE/config débil, credenciales o reuso en configs, SUID/sudo/capabilities, servicios mal configurados) antes que fuzzing profundo.
- Si tenés comprobaciones independientes, ejecutalas en paralelo en el mismo turno; no agrupes comandos que escriben el mismo archivo.
- No repitas reconocimiento ya mapeado salvo que un hecho nuevo abra una superficie concreta; leé `notes/` antes de relanzar herramientas.
- Con `FOOTHOLD`, pivotá directo a credenciales/configs locales y elevación; no sigas ampliando recon externo sin un bloqueo real.
- Si un vector falla 2 veces con el mismo motivo sin hecho nuevo, documentá `DEADENDS`/`FAILED` y cambiá de vector (el pivot por familia está activo).
- Al cerrar `DONE`, el gate de `PROOF` exige pruebas y artefactos citados: hacé cada verificación de flag/root con evidencia en disco (`loot/` y `notes/`).
