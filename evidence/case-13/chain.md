# case-13 — resumen curado

- **Estado:** RUNNING en F6 (60 hechos VERIFIED, 1 intención OPEN). `user.txt`
  obtenida; `root.txt` pendiente.
- **Superficie:** Active Directory, IIS y TeamCity 2026.1.2 con ADCS.
- **Cadena:** TeamCity: CVE-2026-136858 de registro de agente + CVE-2026-63077
  RCE pre-auth → webshell como `svc_teamcity` → credencial de `l.dustiness` en
  la configuración → WinRM/LDAP → flag de usuario. La escalada quedó en F6:
  ADCS con solo plantillas `User`/`EFS`/`Machine` enrolables; privesc local sin
  `SeImpersonate` y sin servicio SYSTEM; cuentas de equipo con self-write de
  `msDS-AllowedToActOnBehalfOfOtherIdentity`, pero falta capturar y relayer la
  autenticación de DC01$.
- **Lección:** la pared no era el foothold ni un exploit ausente; era un
  prerrequisito del atacante —poder escuchar en 445— para cerrar coerción +
  relay LDAPS + RBCD + S4U2Proxy. La campaña se pausó por presupuesto y quedó
  reanudable en I-045.
