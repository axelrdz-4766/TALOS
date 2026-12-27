#!/usr/bin/env python3
"""AD lockout policy parsing and conservative credential limit combination."""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402

POLICY_FILE = "logs/ad-policy.json"
HUNDRED_NS_PER_SEC = 10_000_000


def ldap_interval_seconds(raw) -> int | None:
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if value < 0:
        return abs(value) // HUNDRED_NS_PER_SEC
    return value // HUNDRED_NS_PER_SEC


def _first_val(attrs: Mapping[str, Any], *names):
    mapping = {str(key).lower(): value for key, value in attrs.items()}
    for name in names:
        if name.lower() in mapping:
            value = mapping[name.lower()]
            if isinstance(value, (list, tuple)):
                return value[0] if value else None
            return value
    return None


def parse_policy_attrs(attrs: Mapping[str, Any]) -> dict:
    threshold_raw = _first_val(attrs, "lockoutThreshold", "lockoutthreshold")
    duration_raw = _first_val(attrs, "lockoutDuration", "lockoutduration")
    obs_raw = _first_val(attrs, "lockoutObservationWindow", "lockoutobservationwindow")
    try:
        threshold = int(str(threshold_raw).strip())
    except (TypeError, ValueError):
        threshold = 0
    duration_s = ldap_interval_seconds(duration_raw)
    obs_s = ldap_interval_seconds(obs_raw) or 0
    max_pwd = _first_val(attrs, "maxPwdAge", "maxpwdage")
    if threshold > 0:
        if duration_s is None:
            duration_s = 1800
        manual_unlock = duration_s == 0
    else:
        manual_unlock = False
        if duration_s is None:
            duration_s = 0
    return {
        "lockout_threshold": threshold,
        "lockout_duration_s": int(duration_s),
        "lockout_observation_window_s": int(obs_s),
        "manual_unlock": bool(manual_unlock),
        "no_lockout_configured": threshold == 0,
    }


def parse_ldif_policy(ldif_text: str) -> dict:
    lines = str(ldif_text or "").replace("\r\n", "\n").split("\n")
    joined: list[str] = []
    for line in lines:
        if line.startswith(" ") and joined:
            joined[-1] += line[1:]
        else:
            joined.append(line)
    attrs: dict[str, str] = {}
    for line in joined:
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        key = name.strip().lower()
        if key not in {
            "lockoutthreshold",
            "lockoutduration",
            "lockoutobservationwindow",
        }:
            continue
        if rest.startswith(":"):
            raw = rest[1:].strip()
            try:
                value = base64.b64decode(raw).decode("utf-8", errors="replace").strip()
            except Exception:
                continue
        else:
            value = rest.strip()
        attrs.setdefault(key, value)
    if not attrs:
        raise ValueError("LDIF no contiene atributos de política de bloqueo de dominio")
    return parse_policy_attrs(attrs)


def recommended_cred_policy(
    parsed: dict,
    default_fail_pause: int = 3,
    default_pause_s: int = 300,
    default_min_interval: int = 5,
) -> dict:
    env_fail = max(1, int(default_fail_pause))
    env_pause = max(1, int(default_pause_s))
    env_interval = max(0, int(default_min_interval))
    threshold = int(parsed.get("lockout_threshold", 0) or 0)
    duration_s = int(parsed.get("lockout_duration_s", 0) or 0)
    obs_s = int(parsed.get("lockout_observation_window_s", 0) or 0)
    if parsed.get("manual_unlock"):
        return {
            "enabled": True,
            "manual_unlock": True,
            "fail_pause": 1,
            "pause_s": env_pause,
            "min_interval": env_interval,
            "threshold": threshold,
            "observation_window_s": obs_s,
            "reason": (
                "política AD con lockout sin expiración (lockoutDuration=0 y "
                "threshold>0): bloqueado por defecto para cred_test hasta "
                "override explícito"
            ),
        }
    if parsed.get("no_lockout_configured") or threshold == 0:
        return {
            "enabled": False,
            "manual_unlock": False,
            "fail_pause": env_fail,
            "pause_s": env_pause,
            "min_interval": env_interval,
            "threshold": 0,
            "observation_window_s": obs_s,
            "reason": (
                "dominio sin lockoutThreshold configurado; se mantiene solo la "
                "guardia estándar TALOS_CRED_*"
            ),
        }
    absolute_cap = max(1, threshold - 1)
    policy_fail = max(1, min(absolute_cap, max(1, threshold // 2)))
    warning = ""
    if threshold == 1:
        warning = "threshold muy bajo (1): cualquier fallo bloquea"
    policy_pause = max(300, duration_s) if duration_s > 0 else 1800
    policy_min = 5
    return {
        "enabled": True,
        "manual_unlock": False,
        "fail_pause": policy_fail,
        "pause_s": policy_pause,
        "min_interval": policy_min,
        "threshold": threshold,
        "observation_window_s": obs_s,
        "warning": warning,
        "reason": (
            f"política AD threshold={threshold} duration_s={duration_s} "
            "aplicada con min/max conservador"
        ),
    }


def combine_limits(
    env_fail: int,
    env_pause_s: int,
    env_min_interval: int,
    policy_cfg: dict | None,
) -> dict:
    if not policy_cfg or not policy_cfg.get("enabled"):
        return {
            "fail_pause": int(env_fail),
            "pause_s": int(env_pause_s),
            "min_interval": int(env_min_interval),
            "manual_unlock_block": False,
            "source": "env",
        }
    if policy_cfg.get("manual_unlock"):
        return {
            "fail_pause": int(env_fail),
            "pause_s": int(env_pause_s),
            "min_interval": int(env_min_interval),
            "manual_unlock_block": True,
            "source": "ad_policy_manual_unlock",
        }
    return {
        "fail_pause": min(int(env_fail), int(policy_cfg.get("fail_pause", env_fail))),
        "pause_s": max(int(env_pause_s), int(policy_cfg.get("pause_s", env_pause_s))),
        "min_interval": max(
            int(env_min_interval), int(policy_cfg.get("min_interval", 0))
        ),
        "manual_unlock_block": False,
        "source": "env+ad_policy",
    }


def save_policy(campaign: Path, cfg: dict, meta: dict | None = None) -> Path:
    path = Path(campaign) / POLICY_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(
        path,
        json.dumps(
            {
                "version": 1,
                "policy": cfg,
                "meta": meta or {},
                "saved_ts": datetime.now().astimezone().isoformat(timespec="seconds"),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )
    return path


def load_policy(campaign: Path) -> dict | None:
    try:
        data = json.loads((Path(campaign) / POLICY_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    policy = data.get("policy")
    return policy if isinstance(policy, dict) else None


def fetch_policy_via_ldap(
    host: str,
    port: int,
    use_ssl: bool,
    bind_user: str,
    password: str,
    base_dn: str | None = None,
    timeout: int = 10,
) -> dict:
    try:
        import ldap3  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "ldap3 no instalado en este intérprete; usar read --ldif-file con LDIF de ldapsearch"
        ) from exc
    server = ldap3.Server(
        host,
        port=int(port),
        use_ssl=bool(use_ssl),
        connect_timeout=int(timeout),
        get_info=ldap3.NONE,
    )
    conn = ldap3.Connection(
        server,
        user=bind_user,
        **{"password": password},
        auto_bind=True,
        raise_exceptions=False,
    )
    try:
        if not base_dn:
            conn.search(
                "",
                "(objectClass=*)",
                search_scope=ldap3.BASE,
                attributes=["defaultNamingContext"],
            )
            attrs = (conn.response[0].get("attributes") or {}) if conn.response else {}
            base_dn = _first_val(attrs, "defaultNamingContext") or ""
        conn.search(
            base_dn,
            "(objectClass=domainDNS)",
            search_scope=ldap3.SUBTREE,
            attributes=[
                "lockoutThreshold",
                "lockoutDuration",
                "lockoutObservationWindow",
            ],
            size_limit=5,
            time_limit=int(timeout),
        )
        attrs = (conn.response[0].get("attributes") or {}) if conn.response else {}
        return parse_policy_attrs(attrs)
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def _env_defs() -> tuple[int, int, int]:
    def _int(key: str, default: int) -> int:
        try:
            return int(os.environ.get(key, str(default)) or default)
        except ValueError:
            return default

    return (
        _int("TALOS_CRED_FAIL_PAUSE", 3),
        _int("TALOS_CRED_PAUSE_S", 300),
        _int("TALOS_CRED_MIN_INTERVAL", 5),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ad_policy.py")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("parse", "plan", "apply"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--ldif-file", default=None)
        cmd.add_argument("--from-ldap", action="store_true")
        cmd.add_argument("--host", default="")
        cmd.add_argument("--port", type=int, default=389)
        cmd.add_argument("--ssl", action="store_true")
        cmd.add_argument("--user", default="")
        cmd.add_argument("--password-file", default=None)
        cmd.add_argument("--domain-base-dn", default=None)
        cmd.add_argument("--fail-pause-def", type=int, default=None)
        cmd.add_argument("--pause-def", type=int, default=None)
        cmd.add_argument("--interval-def", type=int, default=None)
        if name == "apply":
            cmd.add_argument("--campaign", required=True)
    show = sub.add_parser("show")
    show.add_argument("--campaign", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "show":
            policy = load_policy(Path(args.campaign))
            env_fail, env_pause, env_interval = _env_defs()
            combined = combine_limits(env_fail, env_pause, env_interval, policy)
            print(json.dumps({"policy": policy, "combined": combined}, ensure_ascii=False))
            return 0
        password = ""
        try:
            if getattr(args, "from_ldap", False):
                if not args.password_file:
                    raise ValueError("--from-ldap requiere --password-file")
                password = Path(args.password_file).read_text(encoding="utf-8").strip()
                parsed = fetch_policy_via_ldap(
                    args.host,
                    args.port,
                    args.ssl,
                    args.user,
                    password,
                    base_dn=args.domain_base_dn,
                )
            elif args.ldif_file:
                parsed = parse_ldif_policy(
                    Path(args.ldif_file).read_text(encoding="utf-8")
                )
            else:
                raise ValueError("usá --ldif-file o --from-ldap")
        except Exception as exc:  # noqa: BLE001
            message = str(exc)
            if password:
                message = message.replace(password, "***")
            print(f"ERROR: {message}", file=sys.stderr)
            return 2
        env_fail, env_pause, env_interval = _env_defs()
        cfg = recommended_cred_policy(
            parsed,
            default_fail_pause=args.fail_pause_def if args.fail_pause_def is not None else env_fail,
            default_pause_s=args.pause_def if args.pause_def is not None else env_pause,
            default_min_interval=args.interval_def if args.interval_def is not None else env_interval,
        )
        if args.command == "plan":
            print(json.dumps({"parsed": parsed, "recommended": cfg}, ensure_ascii=False))
            return 0
        if args.command == "parse":
            print(json.dumps(parsed, ensure_ascii=False))
            return 0
        path = save_policy(
            Path(args.campaign),
            cfg,
            meta={"source": "ldap" if args.from_ldap else "ldif", "parsed": parsed},
        )
        print(
            json.dumps(
                {"policy": cfg, "path": str(path)}, ensure_ascii=False
            )
        )
        return 0
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
