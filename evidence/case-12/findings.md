# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F5 | Foothold SSH svc-infra (uid 1000) con password Kafka SASL leida por XXE en server.properties | python3 notes/ssh-reuse-kafka.py | notes/ssh-reuse-kafka.txt, notes/post-foothold-enum.txt | 2026-12-27T17:08:33-06:00 | Acceso inicial |
| F6 | Password del usuario default de ClickHouse filtrada en argv de clickhouse-client durante el run del drainer root (CWE-214); default tiene GRANT ALL ON *.* incluido FILE, URL, KAFKA, CREATE USER | python3 notes/ch-pw-capture.py | notes/ch-pw-capture.txt, notes/ch-pw-capture.py, loot/creds.txt | 2026-12-27T23:40:53Z | Admin ClickHouse |
| F6 | Escritura FILE via ClickHouse default sobre /var/lib/clickhouse/user_files/aidx_quarantine.py (formatter ejecutado como root por aidx-dlq-drainer.service) -> ejecucion root; /usr/local/bin/rootbash SUID 4755 | python3 notes/ch-root-exploit.py | notes/ch-root-exploit.txt, notes/ch-root-exploit.py, notes/root-verify.txt, loot/rootproof, loot/rootproof-ls.txt | 2026-12-27T23:42:55Z | Root (uid=0) |
| F8 | Flag root /root/root.txt y flag usuario ~/user.txt leidas como root | /usr/local/bin/rootbash -p -c 'cat /root/root.txt; cat ~/user.txt' | loot/rootflag.txt, loot/loot_user_martin_cole.txt, loot/flags.txt, notes/root-verify.txt | 2026-12-27T23:44Z | Flags obtenidas |

## Cadena
1. Recon (F-001..F-013): puertos 22/80/8081/33881; vhost <target-host> Spring Boot con /actuator/heapdump -> H2 creds svc_events (F-008).
2. XXE en el pipeline AIDX (F-024) -> lectura de /opt/kafka_2.13-4.3.1/config/server.properties (F-041): password Kafka de svc-infra (<redacted>).
3. Reuso de password por SSH (F-044): FOOTHOLD svc-infra uid1000 en case-12.
4. Enumeracion F6 (F-045..F-059): aidx-dlq-drainer.service root oneshot cada 2 min ejecuta python3 /var/lib/clickhouse/user_files/aidx_quarantine.py (formatter) y en _record() llama clickhouse-client --user default --password $(cat /etc/partner-sync/ch.pw).
5. I-026 (F-060): produccion de mensajes en aidx.flightleg.dlq.v1 y polling de /proc/<pid>/cmdline captura la password default de ClickHouse: N3v3rs33nD4T4; SHOW GRANTS confirma ALL ON *.* con FILE.
6. Escritura FILE de un payload Python sobre aidx_quarantine.py via HTTP ClickHouse loopback 127.0.0.1:8123 (default) (F-061); el siguiente run del timer como root ejecuta el payload -> /tmp/rootproof (uid=0(root)), /tmp/rootflag.txt, SUID /usr/local/bin/rootbash.
7. Verificacion independiente como svc-infra: /usr/local/bin/rootbash -p -c 'id; cat /root/root.txt; cat ~/user.txt' => euid=0(root), flags <redacted-hex32> y <redacted-hex32> (F-062).
