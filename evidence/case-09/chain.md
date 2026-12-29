# case-09 — resumen curado

- **Estado:** DONE (28 hechos VERIFIED). Root y ambas flags verificadas.
- **Superficie:** Langflow 1.10.0, gateway LiteLLM y servicio de modelos.
- **Cadena:** CVE-2026-9198 en Langflow → ejecución en contenedor → gateway
  LiteLLM 1.83.3; escape de RestrictedPython por frame walking en
  `/guardrails/test_custom_code` → RCE en el host como `litellm` → flag de
  usuario → `manifest.json` y directorio del modelo escribibles por `litellm` →
  `custom_ops` con `evil.so` cargado por el servicio root → constructor root →
  flags.
- **Lección:** la elevación no vino de SUID clásicos sino del loader de modelos
  que ejecutaba como root un manifest controlado por el usuario.
