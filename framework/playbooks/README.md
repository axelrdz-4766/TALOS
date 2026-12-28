# PLAYBOOKS — catálogo por producto/servicio

Un archivo por producto (`freepbx.md`, `wordpress.md`, ...). Formato fijo:
Huella → Rutas → Vectores probados (tabla con resultado) → Privesc conocida →
Gotchas. Solo se anota material validado en una caja; nada de teoría sin
ejecutar. Al cerrar una caja, actualizar el playbook si hicimos un hallazgo
nuevo.

## Índice
- [recon.md](recon.md) — RECON v2: superficie, fingerprint, fuentes, topología, hipótesis y cobertura
- [freepbx.md](freepbx.md) — FreePBX/Asterisk (SQLi→RCE, privesc por incron/dahdi)
- [printer-stack.md](printer-stack.md) — stack de impresión LPD/PJL (RCE → FS → FD relay)
- [async-pipeline.md](async-pipeline.md) — ingest → cola → parser → almacén (XXE downstream, credenciales en argv, formatter root)
- [windows-ad.md](windows-ad.md) — SMB/WinRM/RDP/LDAP/Kerberos: enumeración, credenciales, ADCS, Kerberoasting y lateral
- [cloud-identity.md](cloud-identity.md) — metadata cloud, tokens de instancia y escalada de identidad
- [edge-control-plane.md](edge-control-plane.md) — edge HTTP/SSRF: mapa de upstreams, vhosts y endpoints de estado
- [packagekit.md](packagekit.md) — PackageKit D-Bus / CVE-2026-41651 (TOCTOU de flags, misma conexión)
- [marimo.md](marimo.md) — Marimo notebook: CVE-2026-39987, WebSocket pre-auth /terminal/ws
- [linux-services.md](linux-services.md) — inventario F6 de daemons root, systemd, D-Bus y polkit
- [x11-pivot.md](x11-pivot.md) — pivot por X11 local sin auth (XTEST/EWMH, Openbox, gotchas stdin/coordenadas/SUID)
