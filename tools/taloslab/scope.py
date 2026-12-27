"""Scope checks for TALOS probes, delegating to scripts/scope.py."""
from __future__ import annotations

import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

from . import load_script_module

_root_scope = load_script_module("_root_scope", "scope.py")


def check_host(
    host: str,
    campaign: Path | None = None,
    resolve_dns: bool = True,
) -> tuple[bool, str]:
    camp = Path(campaign) if campaign is not None else Path.cwd()
    info = _root_scope.target_info(camp)
    host_norm = _root_scope.normalize_host(host)
    if not host_norm:
        return False, "host vacío"
    try:
        ipaddress.ip_address(host_norm)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        if _root_scope.in_scope_ip(host_norm, info):
            return True, f"IP en alcance: {host_norm}"
        return False, f"IP fuera de alcance: {host_norm}"
    guard_ok = _root_scope.guard_allows(host_norm, info) or _root_scope.anchored(
        host_norm, info
    )
    if not guard_ok:
        return False, f"host fuera de TARGET.md/ALLOWED_HOSTS: {host_norm}"
    if resolve_dns:
        ips = _root_scope.resolve_hosts(host_norm)
        if ips:
            external = [
                address for address in ips if not _root_scope.in_scope_ip(address, info)
            ]
            if external:
                return (
                    False,
                    f"{host_norm} resuelve a IPs fuera de alcance: "
                    f"{','.join(sorted(external))}",
                )
            return True, f"host anclado y DNS dentro de alcance: {host_norm}"
        return True, "resolución local vía vhost/--resolve; destino de red validado aparte"
    return True, f"host anclado en TARGET.md: {host_norm}"


def check_url(
    url: str,
    campaign: Path | None = None,
    resolve_ip: str | None = None,
    resolve_dns: bool = True,
) -> tuple[bool, str]:
    camp = Path(campaign) if campaign is not None else Path.cwd()
    parts = urlsplit(str(url or ""))
    if parts.scheme.lower() not in {"http", "https"}:
        return False, "scheme no soportado (solo http/https)"
    hostname = parts.hostname or ""
    if not hostname:
        return False, "URL sin hostname"
    if ".." in hostname:
        return False, "hostname inválido (contiene ..)"
    if parts.username or parts.password:
        return False, "URL con credenciales no permitida"
    info = _root_scope.target_info(camp)
    host_norm = _root_scope.normalize_host(hostname)
    host_ok = (
        _root_scope.guard_allows(host_norm, info)
        or _root_scope.in_scope_ip(host_norm, info)
        or _root_scope.anchored(host_norm, info)
    )
    if not host_ok:
        return False, f"host fuera de alcance: {host_norm}"
    if resolve_ip is not None and str(resolve_ip).strip():
        candidate = str(resolve_ip).strip().strip("[]")
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            return False, f"resolve_ip inválido: {resolve_ip}"
        if not _root_scope.in_scope_ip(str(address), info):
            return False, f"IP de conexión fuera de alcance: {address}"
        return True, f"host anclado y conexión a IP en alcance: {address}"
    return check_host(hostname, camp, resolve_dns)
