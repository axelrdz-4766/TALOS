# INTENTS

Estados: OPEN | DONE | DROPPED. Una por iteración.

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| I-001 | DONE | F-005, F-006 | PUT admin/settings/update is_admin=1 | curl -b cj -X PUT .../admin/settings/update | is_admin=1, auth true | no | rol admin | 2026-11-27 |
| I-002 | DROPPED | F-012 | GameOver(lay) privesc | g1vi/PD/metacopy one-liners | uid=0 host | no | root | 2026-11-27 |
| I-003 | DONE | F-011, F-012 | CVE-2023-0386 PoC xkaneiki | ./fuse bg + ./exp | uid=0 real | no | root/flags | 2026-11-27 |
