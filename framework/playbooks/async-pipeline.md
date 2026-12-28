<!-- talos-playbook tags: async,pipeline,kafka,xxe,ingest,clickhouse,queue -->
# Playbook — pipeline asíncrono (ingest → cola → parser → almacén)

## Huella

- Un endpoint HTTP de ingesta responde `202`/`ok` y aclara que la validación
  real ocurre "downstream" o en otro proceso.
- Hay temas/colas (Kafka, RabbitMQ, SQS), tablas de staging o un almacén
  consultable (ClickHouse, PostgreSQL, Elasticsearch) del mismo dominio.
- El puerto de la base cierra conexiones sin banner desde fuera, pero el
  servicio escucha en loopback y es alcanzable por un vhost.
- La aplicación web principal está limitada (solo health/status), pero un
  consumidor o formatter corre como otro usuario o como root.

## Rutas

- El `Location` de una redirección suele revelar el vhost principal. De ahí se
  deriva el dominio padre y se prueba el sufijo completo con `Host`/`--resolve`
  (no esperes que DNS público resuelva nombres de laboratorio).
- Fuentes del almacén: `/openapi.json`, `/docs`, `/metrics`, `/actuator/heapdump`,
  credenciales en el heapdump, variables de entorno en unidades systemd.
- Superficie de consumidores: temas de entrada/salida, tablas `_kafka`/`_mv`,
  ficheros de configuración y unidades `*.service` que ejecutan scripts.
- Búsqueda de secretos en argv de procesos periódicos (ver más abajo).

## Vectores probados (validado en caja HTB, 2026-12)

| vector | observación / patrón | resultado |
| --- | --- | --- |
| Ingesta 202 no parsea | El endpoint solo valida tamaño y forma; el parser real es un worker | El payload diferencial no se refleja allí; hay que leer el almacén de salida |
| XXE downstream | Entidad `file://` en un campo que el validador copia al almacén | Lectura de ficheros como el usuario del parser; se ve en la tabla de salida |
| Credencial en heapdump reutilizada | Spring Boot expone `/actuator/heapdump`; contraseña H2/BD en claro | Reutilizable en otro servicio (base/vhost) aunque no en SSH |
| Base con privilegios limitados | ClickHouse con `GRANT SELECT,INSERT` y sin `FILE/URL/DDL` | Sirve para leer/inyectar datos; no para escribir ficheros todavía |
| Credencial en argv de un timer root | `clickhouse-client --user ... --password ...` lanzado por un unit `oneshot` | `tools/argv-secret --seconds 140` la captura; permite abusar de `FILE` |
| Escritura de formatter root | Directorio `user_files` de la base escribible por el admin local | El unit root ejecuta el script en el siguiente tick → ejecución root |
| Sin egress | El target no alcanza al atacante; solo loopback y su propia red | XXE/SSRF ciego con oráculo local (tiempo, tablas, logs), no callbacks |

## Privesc conocida

- Unit root `oneshot` que ejecuta un script/`formatter` en un directorio
  controlado por el servicio de base de datos o por el usuario de la app.
- `clickhouse-client` con la contraseña en argv: muestrear `/proc/<pid>/cmdline`
  durante la ventana del timer, no solo con `ps` una vez.
- `INSERT INTO FUNCTION file(...)` o `INTO OUTFILE` como usuario con privilegio
  `FILE`: escribir un script que el root ejecute después.
- Un usuario de aplicación con `ExecStart` en un `tmp` compartido suele ser
  suficiente para escalar sin exploit de kernel.

## Gotchas

- `ProtectHome=true` y `NoNewPrivileges=1` en el parser pueden impedir leer
  `/home` o ejecutar binarios; usar `/proc/self` y rutas de configuración.
- Un fichero XML no se puede leer con una entidad simple si su contenido tiene
  `&`, `<` o NUL; orientarse a `file://` de texto plano o a la API del servicio.
- Un puerto que cierra sin banner en ~0.1 s puede ser un listener local-only:
  no gastar más de 2 intentos en adivinar protocolos; buscar el vhost o el
  proceso que lo posee.
- La cola puede estar retenida: confirmar consumidor y lag antes de esperar que
  el payload se procese; un falso negativo puede ser un mensaje que nunca salió.
- El secreto en argv puede rotar o vivir solo durante el tick; guardar el
  comando exacto y la hora, y verificar la credencial con una lectura benigna.
