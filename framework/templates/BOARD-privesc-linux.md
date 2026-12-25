# BOARD privesc linux

| # | vector | comando | esperado | estado | evidencia |
| --- | --- | --- | --- | --- | --- |
| 0 | inventario root/D-Bus completo | subir y ejecutar `f6-inventory` en el target; traer salida a `notes/` | `ROOTSVC:` con paquetes, units y D-Bus | TODO | |
| 1 | sudo sin pass | `sudo -l` | NOPASSWD o GTFOBins | TODO | |
| 2 | SUID | `find /usr /bin /sbin /opt /var /home /tmp -perm -4000 -type f 2>/dev/null` | binario GTFOBins | TODO | |
| 3 | SGID | `find /usr /bin /sbin /opt /var /home /tmp -perm -2000 -type f 2>/dev/null` | grupo abusable | TODO | |
| 4 | capabilities | `getcap -r / 2>/dev/null` | cap_setuid | TODO | |
| 5 | cron | `cat /etc/crontab /etc/cron.*/* 2>/dev/null` | script escribible | TODO | |
| 6 | timers | `systemctl list-timers --all` | unidad escribible | TODO | |
| 7 | servicios | `ps aux --forest` + permisos | unit o PATH escribible | TODO | |
| 8 | passwd escribible | `ls -l /etc/passwd /etc/shadow` | escritura directa | TODO | |
| 9 | grupos | `id` | docker/lxd/disk/backup | TODO | |
| 10 | creds en archivos | `grep -riE "pass\|token\|key" ~ /var/www /opt /srv 2>/dev/null` | plaintext | TODO | |
| 11 | historial/backups | `cat ~/.*history; find /home /var /opt /srv /tmp -name "*.bak" -o -name "*.old" 2>/dev/null` | creds | TODO | |
| 12 | claves SSH | `find /home /root /etc -name "id_*" -o -name "authorized_keys" 2>/dev/null` | clave usable | TODO | |
| 13 | NFS | `showmount -e <IP>`; `cat /etc/exports` | no_root_squash | TODO | |
| 14 | PATH hijack | `sudo -l` + env_keep | PATH relativo | TODO | |
| 15 | wildcard | cron con tar/rsync/chown/7z | inyección | TODO | |
| 16 | logrotate | `cat /etc/logrotate.d/*` | script escribible | TODO | |
| 17 | sockets | `ss -tulpn`; `ls -l /run /tmp` | socket de root | TODO | |
| 18 | kernel | `uname -a`; searchsploit/LES | exploit público | TODO | |
| 19 | polkit/pkexec | `pkexec --version`; `pkaction --verbose`; policies en /usr/share/polkit-1/actions | PwnKit o acción allow_active/auth_admin mal configurada | TODO | |
| 20 | container | `cat /proc/1/cgroup`; `ls /.dockerenv` | escape | TODO | |
| 21 | daemons root con API D-Bus/systemd | `busctl list --no-pager`; `systemctl list-units --type=service --all`; `systemctl list-sockets`; `ps -eo user,pid,args` | servicio root con API sin auth o unit escribible | TODO | |
| 22 | gestor de paquetes D-Bus | `dpkg-query -W -f='${Package} ${Version} ${Status}\n'` para packagekit/aptdaemon/snapd; `service packagekit status`; `busctl list` | daemon root con transacción de instalación vulnerable | TODO | |
| 23 | inventario de paquetes y CVE | `dpkg-query -W -f='${Package} ${Version}\n'`; mapear versiones con NVD/OSV/searchsploit | paquete instalado con LPE conocida | TODO | |
| 24 | apport / core_pattern | `cat /proc/sys/kernel/core_pattern`; `ls -la /var/crash`; `apport-cli --version` | .crash o hook procesado como root | TODO | |
| 25 | snap / snap-confine | `snap --version`; `ls /snap`; `getcap /usr/lib/snapd/snap-confine`; `findmnt` | SUID/cap abusable o dirty_sock | TODO | |
| 26 | agentes de seguridad / EDR | `ps -eo user,pid,args`; `systemctl status sysmon laurel auditd` | config o binario escribible, API local | TODO | |
