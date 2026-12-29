# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F4 | Langflow 1.10.0 RCE sin auth via /api/v1/auto_login + /api/v1/validate/code (CVE-2026-9198) | bash notes/exploit-9198.sh '<cmd>' | notes/probe_i008.txt, notes/evidence/E-0008/record.json | 2026-12-26T00:51 | ejecucion de comandos en contenedor langflow (case-09) |
| F6 | RCE en proceso host LiteLLM uid=1001 via escape sandbox RestrictedPython /guardrails/test_custom_code (frame walk f_globals os.popen) | notes/cmd_i015.sh | notes/probe_i015b.txt, notes/evidence/E-0020/record.json | 2026-12-26T01:09 | ejecucion host como litellm |
| F6 | Flag usuario host ~/user.txt = <redacted-hex32> | notes/cmd_i016.sh | loot/user.txt, notes/evidence/E-0022/record.json | 2026-12-26T01:10 | user flag |
| F6 | ROOTSVC: case-09-model-server.service User=root carga manifest.json y custom_ops via onnxruntime; manifest y directorio escribibles por litellm | notes/cmd_i018.sh | notes/probe_i018.txt, notes/probe_i018b.txt, notes/evidence/E-0024/record.json, notes/evidence/E-0025/record.json | 2026-12-26T01:13 | vector privesc litellm -> root |
| F6 | RCE root: evil.so constructor cargado por case-09-model-server root -> /tmp/pwn/id uid=0(root), whoami=root | notes/cmd_i019c.sh | notes/probe_i019c.txt, notes/probe_i019d.txt, notes/evidence/E-0030/record.json, notes/evidence/E-0031/record.json | 2026-12-26T01:16 | root en host case-09 |
| F6 | Flag root /root/root.txt = <redacted-hex32> | notes/cmd_i019c.sh + cmd_i019b.sh | loot/root.txt, notes/probe_i019d.txt, notes/evidence/E-0031/record.json | 2026-12-26T01:16 | root flag |

## Cadena

1. F-001 target <target-ip> (<target-host>) en alcance.
2. F4: Langflow 1.10.0 expuesto con CVE-2026-9198 (/api/v1/auto_login + /api/v1/validate/code) -> ejecucion de comandos en contenedor langflow (case-09). Desde ahi se alcanza el gateway LiteLLM en <target-ip>:4000.
3. F6: LiteLLM 1.83.3 /guardrails/test_custom_code ejecuta Python en RestrictedPython. Escape del sandbox caminando frames (gi_frame -> f_back -> f_globals con os) -> os.popen en el proceso host litellm (uid=1001) (F-022).
4. Como litellm se lee ~/user.txt = <redacted-hex32> (F-023, loot/user.txt).
5. Enumeracion de servicios root: case-09-model-server.service corre como root y carga /var/lib/case-09/models/current/manifest.json; el directorio y manifest.json son propiedad de litellm (770/644) -> escribibles (F-025, F-026, F-027).
6. Se sube evil.so (constructor con syscalls: fork+execve /bin/sh que copia /root/root.txt y /etc/shadow a /tmp/pwn y hace chmod 777) y se agrega custom_ops=['evil.so'] al manifest. case-09-model-loader.path detecta el cambio y reinicia case-09-model-server.service (root), que dlopen evil.so via onnxruntime.
7. El constructor corre como root: /tmp/pwn/id = uid=0(root) gid=0(root); /tmp/pwn/whoami = root; /tmp/pwn/root.txt = <redacted-hex32> (loot/root.txt); /tmp/pwn/shadow con hash root (F-028).

Flags: user.txt = <redacted-hex32>; root.txt = <redacted-hex32>.
