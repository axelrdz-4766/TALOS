#!/usr/bin/env python3
"""Offline analysis of BloodHound JSON collections without Neo4j."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import campaign_batch  # noqa: E402
from campaign_lib import clean_untrusted_inline, read_table, write_text_atomic  # noqa: E402

ACE_PAIRS = [
    ("GenericAll", "GenericAll"),
    ("WriteOwner", "WriteOwner"),
    ("WriteDacl", "WriteDacl"),
    ("Owns", "Owns"),
    ("GenericWrite", "GenericWrite"),
    ("AllExtendedRights", "AllExtendedRights"),
    ("ForceChangePassword", "ForceChangePassword"),
    ("AddMember", "AddMember"),
    ("AllowedToAct", "AllowedToAct"),
]
ACE_MAP = {re.sub(r"[^a-z]", "", key.lower()): value for key, value in ACE_PAIRS}
LOCAL_ADMIN_FIELDS = ("LocalAdmins",)
WRITE_KINDS = {
    "GenericAll", "WriteOwner", "WriteDacl", "Owns", "GenericWrite",
    "AllExtendedRights", "ForceChangePassword", "AddMember", "AllowedToAct",
}


def norm_id(value) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for key in ("ObjectIdentifier", "ObjectId", "id", "name"):
            if value.get(key):
                return str(value[key]).strip()
        return ""
    return str(value or "").strip()


def lookup_key(ref, alias_to_key: dict[str, str]) -> str | None:
    text = norm_id(ref)
    if not text:
        return None
    if text in alias_to_key:
        return alias_to_key[text]
    return alias_to_key.get(text.upper())


def _kind_for(item: dict, filename: str) -> str:
    meta = item.get("meta")
    if isinstance(meta, dict) and isinstance(meta.get("type"), str):
        raw = meta["type"].lower()
        return {
            "groups": "group",
            "users": "user",
            "computers": "computer",
            "domains": "domain",
            "gpos": "gpo",
        }.get(raw, raw.rstrip("s") or "unknown")
    lower = filename.lower()
    for token, kind in (
        ("groups", "group"),
        ("computers", "computer"),
        ("users", "user"),
        ("domains", "domain"),
    ):
        if token in lower:
            return kind
    if "Members" in item:
        return "group"
    props = item.get("Properties") if isinstance(item.get("Properties"), dict) else {}
    if "LocalAdmins" in item:
        return "computer"
    if isinstance(props, dict) and props.get("samaccountname"):
        return "user"
    return "unknown"


def _parse_collect_file(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    items = None
    if path.suffix.lower() == ".jsonl":
        items = []
        for line in text.splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                items.append(value)
    else:
        try:
            data = json.loads(text)
        except ValueError:
            data = None
            lines = []
            for line in text.splitlines():
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if isinstance(value, dict):
                    lines.append(value)
            if lines:
                items = lines
        if items is None and isinstance(data, dict) and isinstance(data.get("data"), list):
            items = [value for value in data["data"] if isinstance(value, dict)]
        elif items is None and isinstance(data, dict) and any(
            key in data
            for key in (
                "ObjectIdentifier",
                "ObjectId",
                "Properties",
                "Members",
                "Aces",
                "Name",
            )
        ):
            items = [data]
        elif items is None and isinstance(data, list):
            items = [value for value in data if isinstance(value, dict)]
    return items


def load_collect(collect_dir: Path) -> dict:
    collect_dir = Path(collect_dir)
    if not collect_dir.is_dir():
        raise ValueError("no existe directorio de colecta")
    nodes: dict[str, dict] = {}
    alias_to_key: dict[str, str] = {}
    skipped_files = 0
    files_read = 0
    skipped_objects = 0
    for path in sorted(list(collect_dir.glob("*.json")) + list(collect_dir.glob("*.jsonl"))):
        try:
            items = _parse_collect_file(path)
        except OSError:
            skipped_files += 1
            continue
        if items is None:
            skipped_files += 1
            continue
        files_read += 1
        for item in items:
            if not isinstance(item, dict):
                continue
            props = item.get("Properties") if isinstance(item.get("Properties"), dict) else {}
            raw_sid = norm_id(
                item.get("ObjectIdentifier")
                or item.get("ObjectId")
                or props.get("objectid")
                or props.get("objectidentifier")
            )
            name_raw = (
                props.get("name")
                or props.get("samaccountname")
                or item.get("Name")
                or ""
            )
            name = str(name_raw or "")
            sid = raw_sid if raw_sid.startswith("S-") else ""
            key = sid if sid else name.upper()
            if not key:
                skipped_objects += 1
                continue
            kind = _kind_for(item, path.name)
            new_node = {
                "key": key,
                "sid": sid,
                "name": name or sid,
                "type": kind,
                "item": item,
            }
            existing = nodes.get(key)
            if existing is not None:
                if len(item) > len(existing.get("item", {})):
                    new_node["item"] = {**existing.get("item", {}), **item}
                else:
                    new_node["item"] = {**item, **existing.get("item", {})}
                members_a = existing.get("item", {}).get("Members")
                members_b = item.get("Members")
                if isinstance(members_a, list) and isinstance(members_b, list):
                    seen = {json.dumps(value, sort_keys=True, default=str) for value in members_a}
                    merged = list(members_a)
                    for value in members_b:
                        marker = json.dumps(value, sort_keys=True, default=str)
                        if marker not in seen:
                            seen.add(marker)
                            merged.append(value)
                    new_node["item"]["Members"] = merged
                aces_a = existing.get("item", {}).get("Aces")
                aces_b = item.get("Aces")
                if isinstance(aces_a, list) and isinstance(aces_b, list):
                    seen_aces = {
                        json.dumps(value, sort_keys=True, default=str)
                        for value in aces_a
                    }
                    merged_aces = list(aces_a)
                    for value in aces_b:
                        marker = json.dumps(value, sort_keys=True, default=str)
                        if marker not in seen_aces:
                            seen_aces.add(marker)
                            merged_aces.append(value)
                    new_node["item"]["Aces"] = merged_aces
                elif isinstance(aces_b, list) and "Aces" not in existing.get("item", {}):
                    new_node["item"]["Aces"] = aces_b
                nodes[key] = new_node
            else:
                nodes[key] = new_node
            if sid:
                alias_to_key[sid] = key
            if name:
                alias_to_key[name.upper()] = key
    return {
        "nodes": nodes,
        "alias_to_key": alias_to_key,
        "files_read": files_read,
        "skipped_files": skipped_files,
        "skipped_objects": skipped_objects,
    }


def edge_results(raw, present: bool) -> tuple[list, bool]:
    if not present or raw is None:
        return [], False
    if isinstance(raw, list):
        return raw, True
    if isinstance(raw, dict):
        collected = bool(raw.get("Collected", True))
        results = raw.get("Results")
        return (results if isinstance(results, list) else []), collected
    return [], False


def build_edges(nodes: dict) -> tuple[list[dict], dict]:
    edges: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    alias_to_key: dict[str, str] = {}
    for key, node in nodes.items():
        if node.get("sid"):
            alias_to_key[str(node["sid"])] = key
        if node.get("name"):
            alias_to_key[str(node["name"]).upper()] = key
    external_refs = 0
    unmodeled: Counter[str] = Counter()

    def _resolve_binding(value):
        nonlocal external_refs
        text = norm_id(value)
        if not text:
            return None
        resolved = lookup_key(value, alias_to_key)
        if resolved:
            return resolved
        if text.startswith("S-") and text not in nodes:
            nodes[text] = {
                "key": text,
                "sid": text,
                "name": text,
                "type": "external",
                "item": {},
            }
            alias_to_key[text] = text
            external_refs += 1
            return text
        return None

    def _add(src: str, dst: str, kind: str, write: bool, inherited: bool) -> None:
        if not src or not dst:
            return
        key = (src, dst, kind)
        if key in seen:
            if not inherited:
                for edge in edges:
                    if (edge["src"], edge["dst"], edge["kind"]) == key:
                        edge["inherited"] = False
                        break
            return
        seen.add(key)
        edges.append(
            {
                "src": src,
                "dst": dst,
                "kind": kind,
                "write": bool(write),
                "inherited": bool(inherited),
            }
        )

    local_admins_collected = 0
    local_admins_missing = 0
    computers_total = 0
    for key, node in list(nodes.items()):
        item = node.get("item", {}) or {}
        kind = node.get("type")
        if kind == "group":
            members, collected = edge_results(
                item.get("Members"), "Members" in item
            )
            if collected:
                for member in members:
                    member_key = _resolve_binding(member)
                    if member_key:
                        _add(member_key, key, "MemberOf", False, False)
        if kind == "computer":
            computers_total += 1
            for field in LOCAL_ADMIN_FIELDS:
                values, collected = edge_results(item.get(field), field in item)
                if collected:
                    local_admins_collected += 1
                else:
                    local_admins_missing += 1
                    continue
                for member in values:
                    member_key = _resolve_binding(member)
                    if member_key:
                        _add(member_key, key, "AdminTo", False, False)
        aces = item.get("Aces")
        if isinstance(aces, list):
            for ace in aces:
                if not isinstance(ace, dict):
                    continue
                right = str(ace.get("RightName", "") or "")
                normalized = re.sub(r"[^a-z]", "", right.lower())
                canonical = ACE_MAP.get(normalized)
                if not canonical:
                    if normalized:
                        unmodeled[normalized] += 1
                    continue
                principal = _resolve_binding(
                    ace.get("PrincipalSID") or ace.get("Principal")
                )
                if principal:
                    _add(
                        principal,
                        key,
                        canonical,
                        canonical in WRITE_KINDS,
                        bool(ace.get("IsInherited", False)),
                    )
    coverage = {
        "nodes_total": len(nodes),
        "nodes_by_type": dict(
            sorted(Counter(str(n.get("type", "unknown")) for n in nodes.values()).items())
        ),
        "computers_total": computers_total,
        "local_admins_collected": local_admins_collected,
        "local_admins_missing": local_admins_missing,
        "external_ref_count": external_refs,
        "unmodeled_ace_type_counts": dict(
            sorted(unmodeled.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ),
    }
    return edges, coverage


def _route_proof_hint(steps: list[dict]) -> str:
    kinds = {step["kind"] for step in steps}
    if "ForceChangePassword" in kinds:
        return (
            "ForceChangePassword muta contraseña en AD: exige aprobación humana "
            "previa; en laboratorio comprobar permiso read-only antes de ejecutar."
        )
    if kinds & {
        "GenericAll", "WriteDacl", "WriteOwner", "GenericWrite", "Owns", "AddMember"
    }:
        return (
            "Verificar permiso efectivo read-only sobre el grupo/objeto (LDAP/SDDL); "
            "cualquier cambio de membresía/DACL requiere gate humano y rollback."
        )
    if "AdminTo" in kinds:
        return (
            "Probar autenticación administrativa read-only (por ejemplo nxc smb "
            "consultando estado admin sin comandos destructivos) y documentar PROOF."
        )
    return "Validar la ruta con oráculo read-only y documentar PROOF antes de actuar."


def find_paths(
    nodes: dict,
    edges: list[dict],
    target: str = "domain admins",
    max_depth: int = 8,
    max_paths: int = 20,
    max_route_len: int = 6,
) -> dict:
    target_lower = str(target or "").strip().lower()
    exact = []
    contains = []
    sid_fallback = []
    for key, node in nodes.items():
        name = str(node.get("name", "") or "")
        lower = name.lower()
        if lower == target_lower:
            exact.append(key)
        elif target_lower and target_lower in lower:
            contains.append(key)
        elif (
            "domain admins" in target_lower or "administradores de dominio" in target_lower
        ) and str(node.get("sid", "")).endswith("-512"):
            sid_fallback.append(key)
    target_keys = sorted(dict.fromkeys(exact + contains + sid_fallback))
    if not target_keys:
        return {
            "ok": False,
            "error": f"objetivo de grupo '{target}' no encontrado en nodos de colecta",
        }
    incoming: dict[str, list[dict]] = {}
    for edge in edges:
        incoming.setdefault(edge["dst"], []).append(edge)
    max_depth = max(1, min(int(max_depth), 12))
    max_route_len = max(1, int(max_route_len))
    routes: list[dict] = []
    direct_members = 0
    for target_key in target_keys:
        queue: list[tuple[str, list[dict], set[str]]] = [
            (target_key, [], {target_key})
        ]
        while queue:
            current, rev_steps, visited = queue.pop(0)
            if len(rev_steps) >= max_depth:
                continue
            for edge in incoming.get(current, []):
                source = edge["src"]
                if source in visited:
                    continue
                steps = rev_steps + [edge]
                if len(steps) == 1 and edge["kind"] == "MemberOf":
                    direct_members += 1
                    continue
                if len(steps) <= max_route_len:
                    ordered = list(reversed(steps))
                    routes.append(
                        {
                            "steps": ordered,
                            "hops": len(ordered),
                            "requires_approval": any(
                                bool(step["write"]) for step in ordered
                            ),
                            "start_type": str(
                                nodes.get(ordered[0]["src"], {}).get("type", "")
                            ),
                            "proof_hint": _route_proof_hint(ordered),
                        }
                    )
                queue.append(
                    (source, steps, visited | {source})
                )
    def _sort_key(route: dict):
        steps = route["steps"]
        return (
            route["hops"],
            sum(1 for step in steps if step["inherited"]),
            1 if route["requires_approval"] else 0,
            "|".join(f"{step['src']}->{step['dst']}:{step['kind']}" for step in steps),
        )

    routes.sort(key=_sort_key)
    output_routes = []
    for route in routes[: max(1, min(int(max_paths), 100))]:
        steps_out = []
        for step in route["steps"]:
            source_node = nodes.get(step["src"], {})
            dest_node = nodes.get(step["dst"], {})
            steps_out.append(
                {
                    "from_name": source_node.get("name", step["src"]),
                    "to_name": dest_node.get("name", step["dst"]),
                    "from_sid": source_node.get("sid", ""),
                    "to_sid": dest_node.get("sid", ""),
                    "kind": step["kind"],
                    "write": bool(step["write"]),
                    "inherited": bool(step["inherited"]),
                }
            )
        output_routes.append(
            {
                **route,
                "steps": steps_out,
                "direct_membership_count": direct_members,
            }
        )
    return {
        "ok": True,
        "target": target,
        "target_keys": target_keys[:5],
        "routes": output_routes,
        "direct_membership_count": direct_members,
    }


def _table_map(path: Path, id_col: str) -> list[list[str]]:
    try:
        header, rows = read_table(path)
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    column = index.get(id_col.lower())
    if column is None:
        return []
    return [
        row
        for row in rows
        if column < len(row) and str(row[column]).strip()
    ]


def write_hypotheses_from_graph(
    campaign: Path,
    analysis: dict,
    sources: list[str] | None = None,
    max_hypotheses: int = 8,
    prioridad: int = 2,
) -> dict:
    campaign = Path(campaign)
    if sources:
        source_ids = [item.strip() for item in sources if str(item).strip()]
    else:
        fact_rows = _table_map(campaign / "FACTS.md", "id")
        if not fact_rows:
            raise ValueError("FACTS.md sin hechos; creá al menos F-001")
        all_ids = [str(row[0]).strip() for row in fact_rows]
        source_ids = all_ids[-3:]
        if all_ids and "F-001" not in source_ids:
            source_ids.insert(0, "F-001")
    if not source_ids:
        raise ValueError("sin fuentes F-### para hipótesis")
    routes = [
        route
        for route in (analysis.get("routes") or [])
        if 1 <= int(route.get("hops", 0)) <= 5
    ]
    if not routes and analysis.get("routes"):
        routes = sorted(
            analysis["routes"], key=lambda route: int(route.get("hops", 0))
        )[:5]
    routes = routes[: max(1, int(max_hypotheses))]
    asset_header: list[str] = []
    asset_rows: list[list[str]] = []
    try:
        asset_header, asset_rows = read_table(campaign / "ASSETS.md")
    except Exception:
        pass
    asset_index = {str(name).strip().lower(): i for i, name in enumerate(asset_header)}
    valor_i = asset_index.get("valor")
    id_i = asset_index.get("id")
    asset_by_value: dict[str, str] = {}
    first_asset_id = ""
    if valor_i is not None and id_i is not None:
        for row in asset_rows:
            if max(valor_i, id_i) >= len(row):
                continue
            aid = str(row[id_i]).strip()
            if aid and not first_asset_id:
                first_asset_id = aid
            value = str(row[valor_i]).strip().lower()
            if value and aid:
                asset_by_value[value] = aid
    to_create: list[dict] = []

    def _ensure_asset(node: dict | None, fallback: str) -> str | None:
        if not node:
            return None
        name = clean_untrusted_inline(str(node.get("name", "") or ""), 80)
        if not name:
            return None
        for known_value, known_id in asset_by_value.items():
            if name.lower() in known_value or known_value in name.lower():
                return known_id
        if any(item["valor"].lower() == name.lower() for item in to_create):
            return name
        if len(to_create) < 15:
            to_create.append(
                {
                    "op": "asset_add",
                    "tipo": "host" if node.get("type") == "computer" else "service",
                    "valor": name,
                    "origen": "ad_graph.json",
                    "evidencia": ",".join(source_ids),
                    "hechos": ",".join(source_ids),
                    "cobertura": "SIN_PROBAR",
                }
            )
            return name
        return fallback or first_asset_id

    existing_hyps: set[str] = set()
    try:
        h_header, h_rows = read_table(campaign / "HYPOTHESES.md")
        h_index = {str(name).strip().lower(): i for i, name in enumerate(h_header)}
        h_col = h_index.get("hipotesis")
        if h_col is not None:
            existing_hyps = {
                " ".join(str(row[h_col]).lower().split())
                for row in h_rows
                if h_col < len(row)
            }
    except Exception:
        pass
    created_assets_count = 0
    ops_hyp: list[dict] = []
    skipped = 0
    node_map = analysis.get("_nodes") if isinstance(analysis.get("_nodes"), dict) else {}
    # Pre-scan route nodes so Batch 1 knows every asset it must create.
    for route in routes:
        for step in route.get("steps", []) or []:
            for side in ("from", "to"):
                ident = str(step.get(f"{side}_sid", "") or "")
                name = str(step.get(f"{side}_name", "") or "")
                node = node_map.get(ident) or node_map.get(name.upper()) or node_map.get(name)
                if node is not None:
                    _ensure_asset(node, first_asset_id)
    # First stage assets (need IDs before hyp_add).
    asset_ops = list(to_create)
    created_assets_ids: list[str] = []
    if asset_ops:
        created_assets_ids = campaign_batch.apply_batch(
            campaign, {"version": 1, "ops": asset_ops}
        )
        created_assets_count = len(created_assets_ids)
        for op, aid in zip(asset_ops, created_assets_ids):
            asset_by_value[op["valor"].lower()] = str(aid)
    for route in routes:
        steps = route.get("steps", []) or []
        if not steps:
            continue
        parts = []
        for step in steps:
            parts.append(f"{step.get('from_name','')}[{step.get('kind','')}]")
        desc = " -> ".join(parts) + f" -> {steps[-1].get('to_name','')}"
        desc = " ".join(desc.split())[:200]
        approval = bool(route.get("requires_approval"))
        hip_text = "Ruta AD: " + desc
        if approval:
            hip_text += (
                " [contiene paso de escritura en AD: requiere gate/aprobación "
                "humana antes de mutar directorio]"
            )
        hip_text = hip_text[:280]
        norm_hip = " ".join(hip_text.lower().split())
        if norm_hip in existing_hyps:
            skipped += 1
            continue
        existing_hyps.add(norm_hip)
        activos = []
        for step in steps:
            for side in ("from", "to"):
                ident = str(step.get(f"{side}_sid", "") or "")
                name_lookup = str(step.get(f"{side}_name", "") or "")
                node = (
                    node_map.get(ident)
                    or node_map.get(name_lookup.upper())
                    or node_map.get(name_lookup)
                )
                if node is None:
                    # Fallback by name: match in route names against assets
                    name = str(step.get(f"{side}_name", ""))
                    for known_value, known_id in asset_by_value.items():
                        if name and (name.lower() in known_value or known_value in name.lower()):
                            if known_id not in activos:
                                activos.append(known_id)
                else:
                    aid = _ensure_asset(node, first_asset_id)
                    if aid and aid not in activos:
                        activos.append(aid)
        if not activos:
            if not first_asset_id:
                aid = _ensure_asset(
                    {"name": analysis.get("target", "AD domain"), "type": "domain"},
                    None,
                )
                if aid:
                    activos.append(aid)
            else:
                activos.append(first_asset_id)
        if not activos:
            continue
        prediccion = (
            "Al partir del nodo de entrada y seguir los pasos indicados (sin mutar "
            "el directorio salvo aprobación) se espera acceso administrativo/efectivo "
            "sobre el objetivo comprobable con oráculo read-only y documentado como PROOF."
        )
        if approval:
            prediccion += (
                " Los pasos de escritura en el directorio requieren aprobacion humana "
                "previa; abrir intencion con gate PENDIENTE:AD_WRITE y no ejecutar "
                "cambios de membresia, DACL o password sin consentimiento."
            )
        prediccion = prediccion[:260]
        ops_hyp.append(
            {
                "op": "hyp_add",
                "activos": ",".join(activos),
                "fuentes": ",".join(source_ids),
                "hipotesis": hip_text,
                "prediccion": prediccion,
                "prioridad": int(prioridad),
                "estado": "NUEVA",
            }
        )
    hyp_ids: list[str] = []
    for start in range(0, len(ops_hyp), 20):
        hyp_ids.extend(
            campaign_batch.apply_batch(
                campaign,
                {"version": 1, "ops": ops_hyp[start : start + 20]},
            )
        )
    return {
        "ok": True,
        "added_hypotheses": len(hyp_ids),
        "hyp_ids": [str(item) for item in hyp_ids],
        "created_assets": created_assets_count,
        "skipped_existing": skipped,
    }


def _run_analysis(collect_dir: Path, target: str, max_depth: int, max_paths: int) -> dict:
    loaded = load_collect(collect_dir)
    nodes = loaded["nodes"]
    edges, coverage = build_edges(nodes)
    coverage.update(
        {
            "files_read": loaded["files_read"],
            "skipped_files": loaded["skipped_files"],
            "skipped_objects": loaded["skipped_objects"],
        }
    )
    result = find_paths(
        nodes, edges, target=target, max_depth=max_depth, max_paths=max_paths
    )
    result["coverage"] = coverage
    if result.get("ok"):
        result["nodes"] = {
            key: {
                "key": node["key"],
                "sid": node.get("sid", ""),
                "name": node.get("name", ""),
                "type": node.get("type", ""),
            }
            for key, node in nodes.items()
        }
    result["edges"] = edges
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ad_graph.py")
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze")
    analyze.add_argument("--dir", required=True)
    analyze.add_argument("--target", default="domain admins")
    analyze.add_argument("--max-depth", type=int, default=8)
    analyze.add_argument("--max-paths", type=int, default=20)
    analyze.add_argument("--out", default="notes/ad-routes.json")
    to_hyp = sub.add_parser("to-hypotheses")
    to_hyp.add_argument("--dir", required=True)
    to_hyp.add_argument("--campaign", required=True)
    to_hyp.add_argument("--sources", default=None)
    to_hyp.add_argument("--max-hypotheses", type=int, default=8)
    to_hyp.add_argument("--prioridad", type=int, default=2)
    to_hyp.add_argument("--target", default="domain admins")
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            result = _run_analysis(
                Path(args.dir), args.target, args.max_depth, args.max_paths
            )
            out_path = Path(args.out)
            write_text_atomic(
                out_path, json.dumps(result, ensure_ascii=False, indent=2) + "\n"
            )
            print(
                json.dumps(
                    {
                        "ok": bool(result.get("ok")),
                        "nodes": result.get("coverage", {}).get("nodes_total", 0),
                        "routes": len(result.get("routes", [])),
                        "out": str(out_path.resolve()),
                    },
                    ensure_ascii=False,
                )
            )
            return 0 if result.get("ok") else 1
        result = _run_analysis(Path(args.dir), args.target, 8, 20)
        if not result.get("ok"):
            print(json.dumps(result, ensure_ascii=False))
            return 1
        # Attach in-memory node map for asset resolution by SID.
        loaded = load_collect(Path(args.dir))
        node_map: dict[str, dict] = {}
        for key, node in loaded["nodes"].items():
            node_map[key] = node
            if node.get("sid"):
                node_map[str(node["sid"])] = node
            if node.get("name"):
                node_map[str(node["name"]).upper()] = node
        result["_nodes"] = node_map
        sources = (
            [item.strip() for item in args.sources.split(",") if item.strip()]
            if args.sources
            else None
        )
        outcome = write_hypotheses_from_graph(
            Path(args.campaign),
            result,
            sources=sources,
            max_hypotheses=args.max_hypotheses,
            prioridad=args.prioridad,
        )
        outcome.pop("_nodes", None)
        print(json.dumps(outcome, ensure_ascii=False))
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
