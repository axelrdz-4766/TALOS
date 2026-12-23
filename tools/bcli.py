#!/usr/bin/env python3
"""Cliente del binder: python3 cli.py <IP> 9998 '<comando>'"""
import socket, sys

ip, port, cmd = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.create_connection((ip, port), timeout=90)
s.sendall(cmd.encode() + b"\x00")
out = b""
s.settimeout(60)
try:
    while True:
        d = s.recv(65536)
        if not d: break
        out += d
except socket.timeout:
    pass
s.close()
sys.stdout.write(out.decode(errors="replace"))
