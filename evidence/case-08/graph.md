```mermaid
flowchart TD
  F_001["F-001 VERIFIED target y alcance definidos"]
  F_002["F-002 VERIFIED <target-ip> TCP abiertos: 22 ssh, 80 http, 443 https (65532 cer…"]
  F_003["F-003 VERIFIED <target-ip> fingerprint: 22 OpenSSH 9.6p1 Ubuntu 3ubuntu13.18; …"]
  F_004["F-004 VERIFIED <target-host> sirve SPA 'case-08 Analytics' (index 908 bytes, c…"]
  F_005["F-005 VERIFIED /assets/app.js descargado (200, 122962 bytes, ofuscado); /api/h…"]
  F_006["F-006 VERIFIED app.js desofuscado (2965 llamadas decoder, 78460 bytes) y paylo…"]
  F_007["F-007 VERIFIED POST /api/validate (JSON {url,format}) hace fetch server-side y…"]
  F_008["F-008 VERIFIED SSRF /api/validate bypass del filtro loopback con IPv4 alternat…"]
  F_009["F-009 VERIFIED SSRF /api/validate con 127.1 enumera 17 puertos loopback: solo …"]
  F_010["F-010 VERIFIED SSRF /api/validate enumera rutas GET en 127.1:5000: /api/health…"]
  F_011["F-011 VERIFIED mapeo CVE local (searchsploit, DB 47182 exploits) sin exploit e…"]
  F_012["F-012 VERIFIED enum POST en https://<target-host>/api/<ruta> (24 rutas, body {…"]
  F_013["F-013 VERIFIED POST /api/validate ignora parametros extra (method, http_method…"]
  F_014["F-014 VERIFIED SSRF GET fuzz en 127.1:5000 (638 paths: wordlist api-endpoints …"]
  F_015["F-015 VERIFIED fuzz POST en https://<target-host>/api/<ruta> (638 paths, wordl…"]
  F_016["F-016 VERIFIED enum vhosts/subdominios *.<target-host> via Host header contra …"]
  F_017["F-017 VERIFIED fuzz estatico/dotfiles en https://<target-host>/ (50 probes cur…"]
  F_018["F-018 VERIFIED metodos no-GET/POST en https://<target-host>/api/* (OPTIONS/HEA…"]
  F_019["F-019 FAILED scan loopback 1-65535 via SSRF /api/validate con 48 hilos agotó…"]
  F_020["F-020 VERIFIED nuevo target <target-ip> es la misma caja case-08: 22/80/443 ab…"]
  F_021["F-021 VERIFIED I-020 probes SSRF /api/validate (51 requests, 171s ~0.3 req/s):…"]
  F_022["F-022 VERIFIED I-021 probes SSRF /api/validate (20 req, 12s): CRLF crudo en ur…"]
  F_023["F-023 VERIFIED SSRF /api/validate scan curado de 84 puertos loopback altos (50…"]
  F_024["F-024 VERIFIED marimo 0.20.4 en loopback 127.1:8888 accesible via SSRF GET /ap…"]
  F_025["F-025 VERIFIED marimo 0.20.4 vulnerable a CVE-2026-39987 (pre-auth RCE via Web…"]
  F_026["F-026 FAILED acceso directo TCP <target-ip>:8888 cerrado (ConnectionRefusedE…"]
  F_027["F-027 FAILED sin transporte a marimo 127.1:8888/terminal/ws: nginx 443 GET /…"]
  F_028["F-028 VERIFIED marimo 0.20.4 pre-auth HTTP via SSRF (I-027, 49 tests, 24.6s): …"]
  F_029["F-029 FAILED I-028 LFI traversal puro en catch-all estatico marimo 0.20.4 vi…"]
  F_030["F-030 FAILED I-029 scan acotado puertos loopback 1-4999 via SSRF /api/valida…"]
  F_031["F-031 FAILED I-030 scan loopback 1025-4999 via SSRF /api/validate (24 hilos,…"]
  F_032["F-032 FAILED I-031 SSRF body-param/header forwarding probado (16 tests): /ap…"]
  F_033["F-033 FAILED I-032 redirect/file bypass: SSRF /api/validate no alcanza al at…"]
  F_034["F-034 FAILED I-033 mpl pre-auth GET marimo 0.20.4 via SSRF (12 tests, 6.0s):…"]
  F_035["F-035 FAILED I-034 scan loopback 5001-12000 via SSRF /api/validate (lote 1, …"]
  F_036["F-036 FAILED I-035 rescan full TCP externo <target-ip> (nmap -p- --min-rate …"]
  F_037["F-037 FAILED I-036 scan loopback 12001-20000 via SSRF /api/validate (lote 4,…"]
  F_038["F-038 FAILED I-037 enum vhosts por SNI contra <target-ip>:443 (72 nombres x2…"]
  F_GATE_001["F-GATE-001 GATE_APROBADO clase: YOLO: aprobación automática en laboratorio | rollback: n…"]
  F_039["F-039 FAILED I-038 SSRF metadata link-local/gateways via IPv4 entero decimal…"]
  F_041["F-041 FAILED I-040 scan loopback 28001-36000 via SSRF /api/validate (lote 6,…"]
  F_040["F-040 FAILED I-039 scan loopback 20001-28000 via SSRF /api/validate (lote 5,…"]
  F_042["F-042 FAILED I-041 egress target->atacante: bind 0.0.0.0:80/443 fallo Permis…"]
  F_043["F-043 FAILED I-042 variantes auth marimo 0.20.4 via SSRF GET /api/validate (…"]
  F_044["F-044 FAILED I-043 scan loopback 36001-44000 via SSRF /api/validate (lote 7,…"]
  F_045["F-045 FAILED I-044 SSH 22 <target-ip>: OpenSSH 9.6p1 Ubuntu-3ubuntu13.18 (nm…"]
  F_046["F-046 FAILED I-045 SSH 22 <target-ip> con usuarios derivados del sitio (mara…"]
  F_047["F-047 FAILED I-046 SSH 22 <target-ip> retry mara:marimo2026 (timeout I-045) …"]
  F_048["F-048 FAILED I-047 reviso CVEs extra marimo 0.20.4 desde /tmp/marimo-nvd.jso…"]
  F_049["F-049 FAILED I-048 scan loopback 44001-51200 via SSRF /api/validate (lote 8,…"]
  F_050["F-050 FAILED I-049 scan loopback 51201-58300 via SSRF /api/validate (lote 9,…"]
  F_051["F-051 FAILED I-050 scan loopback 58301-65535 via SSRF /api/validate (lote 10…"]
  F_052["F-052 FAILED I-051 marimo 0.20.4 nuevas primitivas via SSRF GET (18 tests, 0…"]
  F_053["F-053 VERIFIED I-052 SSRF /api/validate GET http://127.1/status -> nginx edge …"]
  F_054["F-054 VERIFIED I-053 confirma vhost interno accesible desde afuera: https://<t…"]
  F_055["F-055 VERIFIED I-054 WS pre-auth /terminal/ws CVE-2026-39987 via vhost <target…"]
  F_GATE_002["F-GATE-002 GATE_APROBADO clase: YOLO: aprobación automática en laboratorio | rollback: n…"]
  F_GATE_003["F-GATE-003 GATE_APROBADO clase: YOLO: aprobación automática en laboratorio | rollback: n…"]
  F_056["F-056 VERIFIED I-055/I-055b matriz case-01 P2 via PTY WS /terminal/ws como mar…"]
  F_057["F-057 VERIFIED user flag legible por marimo: ~/user.txt perms -rw-r----- root:…"]
  F_058["F-058 FAILED CAPS transporte desde PTY: DNS getent hosts google.com sin resp…"]
  F_059["F-059 VERIFIED /opt: case-08-insights (owner insights), marimo (owner marimo, …"]
  F_060["F-060 VERIFIED I-056 enum privesc read-only via PTY WS (13 probes): retention.…"]
  F_061["F-061 VERIFIED credencial marimo token-password expuesta en cmdline de pid 163…"]
  F_062["F-062 VERIFIED I-057 enum privesc read-only ronda 2 via PTY WS /terminal/ws (8…"]
  F_063["F-063 VERIFIED I-058 enum privesc read-only ronda 3 via PTY WS (10 probes, han…"]
  F_064["F-064 VERIFIED I-059 enum privesc read-only ronda 4 via PTY WS /terminal/ws (4…"]
  F_065["F-065 FAILED sudo -S -l con password del token marimo (<redacted>, 1 intento…"]
  F_066["F-066 VERIFIED I-060 enum read-only ronda 5 via PTY WS (5 probes, handshake 10…"]
  F_067["F-067 VERIFIED I-060 medicion kernel/AF_ALG: socket(AF_ALG,SOCK_SEQPACKET) cre…"]
  F_068["F-068 VERIFIED I-061 confirmacion read-only ronda 6 via PTY WS /terminal/ws (5…"]
  F_069["F-069 VERIFIED I-062 analisis read-only ronda 7 via PTY WS /terminal/ws (5 pro…"]
  F_070["F-070 VERIFIED I-063 inventario read-only ronda 8 via PTY WS /terminal/ws (6 p…"]
  F_071["F-071 VERIFIED I-064 recheck read-only via PTY WS /terminal/ws con stty -echo …"]
  F_072["F-072 VERIFIED I-065 inventario read-only ronda 9 via PTY WS /terminal/ws (10 …"]
  F_073["F-073 VERIFIED I-065 mapeo CVE: NVD keyword PackageKit -> CVE-2026-41651 (pack…"]
  F_074["F-074 VERIFIED I-066 confirmacion read-only pack2theroot via PTY WS /terminal/…"]
  F_GATE_004["F-GATE-004 GATE_APROBADO clase: YOLO: aprobación automática en laboratorio | rollback: n…"]
  F_075["F-075 FAILED I-067 ejecucion PoC CVE-2026-41651 pack2theroot via PTY WS /ter…"]
  F_076["F-076 VERIFIED I-068 verificacion read-only via PTY WS /terminal/ws (handshake…"]
  F_077["F-077 VERIFIED I-069 retry pack2theroot CVE-2026-41651 en MISMA conexion libdb…"]
  F_078["F-078 VERIFIED root flag leida como euid=0 por 2 vias ortogonales (P16): cat /…"]
  I_001(["I-001 DONE barrido full TCP del target"])
  I_002(["I-002 DONE fingerprint de servicios/versiones en 22/80/443 (F2 ENUM)"])
  I_003(["I-003 DONE enum web inicial vhost <target-host> (headers, index, paths com…"])
  I_004(["I-004 DONE bajar /assets/app.js y mapear endpoints /api/ de <target-host>"])
  I_005(["I-005 DONE desofuscar app.js, descifrar payload AES-256-GCM y extraer endp…"])
  I_006(["I-006 DONE probar POST /api/validate (body JSON url/format) y caracterizar…"])
  I_007(["I-007 DONE probar bypass del filtro SSRF de POST /api/validate con variant…"])
  I_008(["I-008 DONE enumerar puertos internos loopback via bypass SSRF /api/validat…"])
  I_009(["I-009 DONE enumerar rutas GET del servicio interno loopback 127.1:5000 via…"])
  I_010(["I-010 DONE mapear CVE de fingerprints (OpenSSH 9.6p1, nginx 1.24.0, case-0…"])
  I_012(["I-012 DONE re-extraer JS cliente en claro y probar parametros extra (metho…"])
  I_011(["I-011 DONE enumerar rutas POST del backend case-08-insights vía https://<t…"])
  I_013(["I-013 DONE fuzz rutas GET del backend interno 127.1:5000 via SSRF /api/val…"])
  I_014(["I-014 DONE fuzz rutas POST en https://<target-host>/api/<ruta> (misma word…"])
  I_015(["I-015 DONE enumerar vhosts/subdominios *.<target-host> (cert SAN wildcard)…"])
  I_016(["I-016 DONE fuzz archivos estaticos/dotfiles/extensiones en https://<target…"])
  I_017(["I-017 DONE probar metodos no-GET/POST (OPTIONS/HEAD/PUT/DELETE/PATCH/TRACE…"])
  I_018(["I-018 DROPPED scan completo de puertos loopback 127.1 (1-65535) via SSRF /api…"])
  I_019(["I-019 DONE verificar target <target-ip> live (22/80/443, <target-host>) y …"])
  I_020(["I-020 DONE sondear SSRF /api/validate con primitivas nuevas acotadas: pars…"])
  I_021(["I-021 DONE probar SSRF /api/validate con CRLF crudo en url JSON (header/Ho…"])
  I_022(["I-022 DONE escaneo acotado de puertos loopback altos (lista curada 84 puer…"])
  I_023(["I-023 DONE enumerar app marimo en 127.1:8888 via SSRF /api/validate (index…"])
  I_024(["I-024 DONE mapear CVE de marimo 0.20.4 (exploit-db/CVE-2026-39987) y sonde…"])
  I_025(["I-025 DONE probar acceso directo TCP <target-ip>:8888 y handshake WebSocke…"])
  I_026(["I-026 DONE probar transporte hacia 127.1:8888/terminal/ws (CVE-2026-39987)…"])
  I_027(["I-027 DONE probar transporte alternativo a marimo 0.20.4: forwarding de he…"])
  I_028(["I-028 DONE probar LFI traversal puro en catch-all estatico de marimo 0.20.…"])
  I_029(["I-029 DONE escaneo acotado puertos loopback 1-4999 no cubiertos via SSRF /…"])
  I_030(["I-030 DONE escaneo loopback 1025-4999 via SSRF /api/validate (24 hilos, ti…"])
  I_031(["I-031 DONE probar si /api/validate reenvia headers/method/body desde el JS…"])
  I_032(["I-032 DONE probar bypass file:// via servidor atacante con redirect 302 (f…"])
  I_033(["I-033 DONE probar endpoints mpl pre-auth GET de marimo 0.20.4 via SSRF /ap…"])
  I_034(["I-034 DONE escaneo loopback 5001-12000 via SSRF /api/validate (lote 1, 24 …"])
  I_035(["I-035 DONE rescan full TCP externo <target-ip> (IP nueva) buscando puertos…"])
  I_036(["I-036 DONE escaneo loopback 12001-20000 via SSRF /api/validate (lote 4, 24…"])
  I_037(["I-037 DONE enum vhosts por SNI contra <target-ip>:443 (SNI+Host coincident…"])
  I_038(["I-038 DONE sondear via SSRF /api/validate endpoints de metadata link-local…"])
  I_039(["I-039 DONE escaneo loopback 20001-28000 via SSRF /api/validate (lote 5, 24…"])
  I_040(["I-040 DONE escaneo loopback 28001-36000 via SSRF /api/validate (lote 6, 24…"])
  I_041(["I-041 DONE probar egress target->atacante en puertos alternos 8080/8443 (f…"])
  I_042(["I-042 DONE sondear bypass de auth marimo 0.20.4 y endpoints publicos GET r…"])
  I_043(["I-043 DONE escaneo loopback 36001-44000 via SSRF /api/validate (lote 7, 24…"])
  I_044(["I-044 DONE enumerar superficie SSH 22 en <target-ip> (banner, auth methods…"])
  I_045(["I-045 DONE probar <=20 creds SSH con usuarios derivados del sitio (Mara Qu…"])
  I_046(["I-046 DONE reintentar SSH mara:marimo2026 (timeout inconcluso I-045) y pro…"])
  I_047(["I-047 DONE revisar CVEs adicionales de marimo 0.20.4 (NVD/OSV local: CVE-2…"])
  I_048(["I-048 DONE escaneo loopback 44001-51200 via SSRF /api/validate (lote 8, 24…"])
  I_049(["I-049 DONE escaneo loopback 51201-58300 via SSRF /api/validate (lote 9, 24…"])
  I_050(["I-050 DONE escaneo loopback 58301-65535 via SSRF /api/validate (lote 10 fi…"])
  I_051(["I-051 DONE probar primitivas nuevas marimo 0.20.4 via SSRF GET: mpl proxy …"])
  I_052(["I-052 DONE probear endpoint interno de estado nginx http://127.1/status vi…"])
  I_053(["I-053 DONE probar vhost <target-host> desde afuera contra <target-ip>:443 …"])
  I_054(["I-054 DONE conectar WS pre-auth wss://<target-host>/terminal/ws (SNI+Host,…"])
  I_055(["I-055 DONE matriz de capacidades case-01 (P2) via PTY pre-auth /terminal/w…"])
  I_056(["I-056 DONE enum privesc read-only via PTY WS /terminal/ws: lectura ~/noteb…"])
  I_057(["I-057 DONE enum privesc read-only ronda 2 via PTY WS /terminal/ws: leer /o…"])
  I_058(["I-058 DONE enum privesc read-only ronda 3 via PTY WS /terminal/ws: cerrar …"])
  I_059(["I-059 DONE enum privesc read-only ronda 4: probar password del token marim…"])
  I_060(["I-060 DONE analisis read-only ronda 5: leer fuente apport 2.28.2 en target…"])
  I_061(["I-061 DONE confirmacion read-only ronda 6 via PTY WS /terminal/ws: (1) bin…"])
  I_062(["I-062 DONE analisis read-only ronda 7 via PTY WS /terminal/ws: flujo de /u…"])
  I_063(["I-063 DONE inventario read-only ronda 8 via PTY WS /terminal/ws: versiones…"])
  I_064(["I-064 DONE recuperar probes desincronizados de I-063 via PTY WS /terminal/…"])
  I_065(["I-065 DONE inventario read-only ronda 9 via PTY WS /terminal/ws (pista hum…"])
  I_066(["I-066 DONE confirmar read-only aplicabilidad de CVE-2026-41651 (pack2thero…"])
  I_067(["I-067 DONE PoC CVE-2026-41651 pack2theroot via PTY WS /terminal/ws: constr…"])
  I_068(["I-068 DONE verificar READ-ONLY efecto de I-067 (pack2theroot): estado de /…"])
  I_069(["I-069 DONE retry pack2theroot CVE-2026-41651 corrigiendo I-067: CreateTran…"])
  I_070(["I-070 DONE cierre de objetivo (completitud): verificar artefacto I-069 (SU…"])
  F_001 --> I_001
  F_001 --> I_019
  F_002 --> I_002
  F_002 --> I_035
  F_003 --> I_003
  F_003 --> I_006
  F_003 --> I_007
  F_003 --> I_008
  F_003 --> I_010
  F_003 --> I_011
  F_003 --> I_015
  F_003 --> I_016
  F_003 --> I_017
  F_003 --> I_019
  F_003 --> I_037
  F_003 --> I_044
  F_003 --> I_045
  F_004 --> I_004
  F_004 --> I_015
  F_004 --> I_016
  F_005 --> I_005
  F_005 --> I_014
  F_005 --> I_017
  F_006 --> I_006
  F_006 --> I_007
  F_006 --> I_008
  F_006 --> I_009
  F_006 --> I_010
  F_006 --> I_011
  F_006 --> I_012
  F_006 --> I_014
  F_006 --> I_045
  F_006 --> I_046
  F_007 --> I_007
  F_008 --> I_008
  F_008 --> I_009
  F_008 --> I_013
  F_008 --> I_018
  F_008 --> I_019
  F_008 --> I_020
  F_008 --> I_021
  F_008 --> I_022
  F_008 --> I_023
  F_008 --> I_024
  F_008 --> I_027
  F_008 --> I_028
  F_008 --> I_029
  F_008 --> I_030
  F_008 --> I_031
  F_008 --> I_032
  F_008 --> I_033
  F_008 --> I_034
  F_008 --> I_036
  F_008 --> I_038
  F_008 --> I_039
  F_008 --> I_040
  F_008 --> I_041
  F_008 --> I_042
  F_008 --> I_043
  F_008 --> I_047
  F_008 --> I_048
  F_008 --> I_049
  F_008 --> I_050
  F_008 --> I_051
  F_008 --> I_052
  F_008 --> I_053
  F_008 --> I_054
  F_009 --> I_009
  F_009 --> I_013
  F_009 --> I_018
  F_009 --> I_019
  F_009 --> I_022
  F_009 --> I_029
  F_009 --> I_030
  F_010 --> I_011
  F_010 --> I_012
  F_010 --> I_013
  F_010 --> I_014
  F_010 --> I_020
  F_010 --> I_021
  F_010 --> I_023
  F_010 --> I_032
  F_012 --> I_012
  F_012 --> I_013
  F_012 --> I_014
  F_012 --> I_017
  F_013 --> I_013
  F_014 --> I_014
  F_014 --> I_018
  F_014 --> I_019
  F_014 --> I_020
  F_014 --> I_021
  F_014 --> I_022
  F_014 --> I_023
  F_014 --> I_024
  F_014 --> I_032
  F_015 --> I_015
  F_016 --> I_016
  F_016 --> I_037
  F_017 --> I_017
  F_019 --> I_019
  F_019 --> I_035
  F_020 --> I_020
  F_020 --> I_021
  F_020 --> I_022
  F_020 --> I_023
  F_020 --> I_024
  F_020 --> I_025
  F_020 --> I_026
  F_020 --> I_027
  F_020 --> I_028
  F_020 --> I_029
  F_020 --> I_030
  F_020 --> I_032
  F_020 --> I_035
  F_020 --> I_037
  F_020 --> I_041
  F_020 --> I_044
  F_020 --> I_045
  F_020 --> I_052
  F_020 --> I_053
  F_021 --> I_021
  F_022 --> I_022
  F_022 --> I_032
  F_023 --> I_023
  F_023 --> I_024
  F_023 --> I_025
  F_023 --> I_026
  F_023 --> I_027
  F_023 --> I_028
  F_023 --> I_029
  F_023 --> I_030
  F_023 --> I_034
  F_023 --> I_036
  F_024 --> I_024
  F_024 --> I_025
  F_024 --> I_026
  F_024 --> I_027
  F_024 --> I_028
  F_024 --> I_029
  F_024 --> I_031
  F_024 --> I_032
  F_024 --> I_033
  F_024 --> I_034
  F_024 --> I_036
  F_024 --> I_038
  F_024 --> I_039
  F_024 --> I_040
  F_024 --> I_041
  F_024 --> I_042
  F_024 --> I_043
  F_024 --> I_047
  F_024 --> I_048
  F_024 --> I_049
  F_024 --> I_050
  F_024 --> I_051
  F_024 --> I_053
  F_024 --> I_054
  F_024 --> I_055
  F_024 --> I_056
  F_024 --> I_057
  F_025 --> I_025
  F_025 --> I_026
  F_025 --> I_027
  F_025 --> I_028
  F_025 --> I_031
  F_025 --> I_041
  F_025 --> I_047
  F_026 --> I_026
  F_027 --> I_027
  F_028 --> I_028
  F_028 --> I_029
  F_028 --> I_031
  F_028 --> I_033
  F_028 --> I_042
  F_028 --> I_047
  F_028 --> I_051
  F_030 --> I_030
  F_030 --> I_031
  F_030 --> I_034
  F_030 --> I_039
  F_030 --> I_040
  F_030 --> I_048
  F_030 --> I_049
  F_031 --> I_034
  F_031 --> I_036
  F_031 --> I_038
  F_032 --> I_042
  F_033 --> I_033
  F_033 --> I_041
  F_035 --> I_036
  F_035 --> I_039
  F_035 --> I_040
  F_036 --> I_044
  F_037 --> I_038
  F_037 --> I_039
  F_037 --> I_040
  F_037 --> I_043
  F_039 --> I_039
  F_039 --> I_040
  F_039 --> I_043
  F_040 --> I_040
  F_040 --> I_043
  F_041 --> I_043
  F_043 --> I_043
  F_043 --> I_051
  F_044 --> I_048
  F_044 --> I_049
  F_045 --> I_045
  F_045 --> I_046
  F_046 --> I_046
  F_047 --> I_047
  F_048 --> I_048
  F_049 --> I_049
  F_050 --> I_050
  F_051 --> I_051
  F_051 --> I_054
  F_052 --> I_052
  F_053 --> I_053
  F_053 --> I_054
  F_053 --> I_055
  F_054 --> I_054
  F_055 --> I_055
  F_055 --> I_070
  F_056 --> I_056
  F_056 --> I_057
  F_056 --> I_058
  F_056 --> I_059
  F_056 --> I_063
  F_056 --> I_064
  F_056 --> I_065
  F_056 --> I_066
  F_056 --> I_067
  F_056 --> I_068
  F_056 --> I_069
  F_057 --> I_056
  F_057 --> I_070
  F_059 --> I_056
  F_059 --> I_057
  F_059 --> I_058
  F_060 --> I_057
  F_060 --> I_058
  F_060 --> I_059
  F_060 --> I_060
  F_062 --> I_058
  F_062 --> I_059
  F_062 --> I_060
  F_062 --> I_062
  F_063 --> I_059
  F_063 --> I_060
  F_063 --> I_061
  F_064 --> I_061
  F_064 --> I_062
  F_066 --> I_061
  F_066 --> I_062
  F_066 --> I_063
  F_067 --> I_061
  F_068 --> I_062
  F_068 --> I_063
  F_069 --> I_063
  F_069 --> I_064
  F_069 --> I_065
  F_070 --> I_063
  F_070 --> I_064
  F_070 --> I_065
  F_070 --> I_066
  F_071 --> I_064
  F_071 --> I_065
  F_072 --> I_066
  F_072 --> I_067
  F_072 --> I_068
  F_073 --> I_066
  F_073 --> I_067
  F_073 --> I_068
  F_073 --> I_069
  F_074 --> I_067
  F_074 --> I_068
  F_074 --> I_069
  F_075 --> I_068
  F_075 --> I_069
  F_076 --> I_069
  F_077 --> I_070
  F_078 --> I_070
  I_001 --> F_002
  I_002 --> F_003
  I_003 --> F_004
  I_004 --> F_005
  I_005 --> F_006
  I_006 --> F_007
  I_007 --> F_008
  I_008 --> F_009
  I_009 --> F_010
  I_010 --> F_011
  I_011 --> F_012
  I_012 --> F_013
  I_013 --> F_014
  I_014 --> F_015
  I_015 --> F_016
  I_016 --> F_017
  I_017 --> F_018
  I_018 --> F_019
  I_019 --> F_020
  I_020 --> F_021
  I_021 --> F_022
  I_022 --> F_023
  I_023 --> F_024
  I_024 --> F_025
  I_025 --> F_026
  I_026 --> F_027
  I_027 --> F_028
  I_028 --> F_029
  I_029 --> F_030
  I_030 --> F_031
  I_031 --> F_032
  I_032 --> F_033
  I_033 --> F_034
  I_034 --> F_035
  I_035 --> F_036
  I_036 --> F_037
  I_037 --> F_038
  I_038 --> F_039
  I_038 --> F_GATE_001
  I_039 --> F_040
  I_040 --> F_041
  I_041 --> F_042
  I_042 --> F_043
  I_043 --> F_044
  I_044 --> F_045
  I_045 --> F_046
  I_046 --> F_047
  I_047 --> F_048
  I_048 --> F_049
  I_049 --> F_050
  I_050 --> F_051
  I_051 --> F_052
  I_052 --> F_053
  I_053 --> F_054
  I_054 --> F_055
  I_054 --> F_GATE_002
  I_055 --> F_056
  I_055 --> F_057
  I_055 --> F_058
  I_055 --> F_059
  I_055 --> F_GATE_003
  I_056 --> F_060
  I_056 --> F_061
  I_057 --> F_062
  I_058 --> F_063
  I_059 --> F_064
  I_059 --> F_065
  I_060 --> F_066
  I_060 --> F_067
  I_061 --> F_068
  I_062 --> F_069
  I_063 --> F_070
  I_064 --> F_071
  I_065 --> F_072
  I_065 --> F_073
  I_066 --> F_074
  I_067 --> F_075
  I_067 --> F_GATE_004
  I_068 --> F_076
  I_069 --> F_077
  I_069 --> F_078
```
