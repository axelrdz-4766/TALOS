# DEADENDS

| ID | primitiva | params_hash | motivo | fase | fecha | cambio | familia |
| --- | --- | --- | --- | --- | --- | --- | --- |
| (mount-NFS-kernel,无sudo) | mount -t nfs{,4} + /sbin/mount.nfs directo | — | 6 intentos | — | — | PR.Sistem SUID helper exige fstab user/entry o root: "failed to apply fstab options" | sin-familia |
| (mountd-TCP-raw-RPC, python) | rpc NULL/MNT v1/v2/v3 correcto rpcvers+fmraming | — | varios | — | — | reply SIEMPRE 0B/tcp y timeout/udp; showmount sí funciona (libtirpc) | sin-familia |
