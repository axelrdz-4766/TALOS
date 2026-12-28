<!-- talos-playbook tags: cloud,imds,ssrf,azure,aws,gcp,metadata,oauth -->
# Playbook — identidad cloud desde una caja (doctrina inicial)

> Estado: doctrina 2026-12; los endpoints y permisos dependen del proveedor.
> Validar la respuesta real antes de convertirla en hecho.

## Huella

- SSRF, fetch de URL, XXE con entidad de red o un proxy interno que alcanza
  `169.254.169.254` o nombres de metadata.
- Credenciales de aplicación en variables de entorno, ficheros de configuración,
  `~/.aws`, `~/.azure`, tokens de Kubernetes o secretos en repositorios.
- Una aplicación con identidad gestionada que habla con Graph/Key Vault/S3.

## Rutas

- AWS IMDSv1: `GET http://169.254.169.254/latest/meta-data/iam/security-credentials/`.
  IMDSv2 exige primero `PUT /latest/api/token` con `X-aws-ec2-metadata-token-ttl-seconds`.
- Azure: `GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=...`
  con cabecera `Metadata: true`.
- GCP: `GET http://metadata.google.internal/computeMetadata/v1/` con
  `Metadata-Flavor: Google`.
- Kubernetes: `~/.kube/config`, service account token y API del cluster.
- Para no probar un objetivo por vez, `tools/ssrf-probe` recorre el catálogo
  curado `framework/recon/ssrf-targets.tsv` a través del fetch/SSRF y marca
  outliers contra una línea base; redacta tokens y omite objetivos que no sean
  loopback, privados o metadata.
- Identidad cloud: Graph/Entra, roles IAM, Key Vault, secretos de aplicación,
  OAuth apps y credenciales de servicio.

## Vectores probados (checklist a validar en caja)

| vector | patrón | resultado esperado |
| --- | --- | --- |
| SSRF a metadata | Leer token/rol desde el servicio interno | credencial temporal con permisos del rol |
| XSS/XXE/URL fetch | Convertir lectura en consulta autenticada | enumeración de identidades y permisos |
| Claves en repositorio | Buscar secretos en Git público/privado | acceso a API/almacén si siguen vigentes |
| OAuth/app de terceros | Consentimiento o secreto de app | token con scope de la aplicación |
| Key Vault/Secrets Manager | Leer secretos con el token obtenido | pivote a datos o servicios |

## Privesc conocida

- Rol de instancia con permisos amplios (lectura de secretos, escritura de
  objetos, unión a recursos).
- Aplicación con permiso para asignarse roles o añadir credenciales.
- Token de Kubernetes montado con permisos sobre pods/secrets.
- Confianza entre tenants/identidades que permite mover el token a otro plano.

## Gotchas

- El SSRF puede ser ciego: usar el propio servicio como oráculo (tiempo,
  estado, almacén) si no hay callback al atacante.
- Algunos metadatos exigen métodos/cabeceras específicas; `GET` simple da 401
  o 404 y no demuestra ausencia.
- No asumir que un token de la instancia sirve para la API pública; probar el
  scope y la audiencia antes de escalar.
- Los tokens expiran. Registrar hora y volver a obtenerlos si falla.
