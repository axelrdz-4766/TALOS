# case-12 — resumen curado

- **Estado:** DONE (51 hechos VERIFIED). Root y ambas flags verificadas.
- **Superficie:** Spring Boot con `actuator/heapdump`, pipeline AIDX, Kafka,
  ClickHouse y un drainer que corre como root.
- **Cadena:** heapdump → credenciales H2 → XXE en el pipeline AIDX → password de
  Kafka → reuso por SSH (`svc-infra`) → captura de la password de ClickHouse en
  `cmdline` de `clickhouse-client` → permiso `FILE` → escritura del formatter
  que ejecuta un timer root → `rootbash` SUID → flags.
- **Lección:** el secreto estaba en la línea de comandos de un proceso root y el
  permiso `FILE` de ClickHouse permitió modificar un script que luego corría
  root.
