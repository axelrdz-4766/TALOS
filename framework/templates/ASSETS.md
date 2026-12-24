# ASSETS

Inventario de activos y cobertura. No editar a mano: usar
`$TALOS_ROOT/scripts/recon_state.py` (`asset add`, `asset set`).
`cobertura`: `SIN_PROBAR` | `EN_CURSO` | `CUBIERTO` | `DESCARTADO`.
`hechos`: uno o más `F-###` con evidencia del activo.
`motivo`: por qué queda pendiente; obligatorio para cerrar F2 con
`SIN_PROBAR`/`EN_CURSO`. Usar `—` si no aplica.

| ID | tipo | valor | padre | origen | evidencia | cobertura | hechos | motivo |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
