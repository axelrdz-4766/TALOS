#!/usr/bin/env python3
"""Playwright worker for browser_probe.py (imports Playwright only in main)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sys
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def host_allowed(
    url: str, allowed_hosts: list[str], allowed_cidrs: list[str]
) -> bool:
    parts = urlsplit(str(url or ""))
    scheme = parts.scheme.lower()
    if scheme in ("about", "data", "blob"):
        return True
    if scheme == "file":
        return False
    if scheme not in ("http", "https"):
        return False
    host = (parts.hostname or "").lower()
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host in {str(item).strip().lower() for item in allowed_hosts}
    for cidr in allowed_cidrs:
        try:
            if address in ipaddress.ip_network(str(cidr), strict=False):
                return True
        except ValueError:
            continue
    return False


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    tmp.replace(path)


def _route_handler(route, allowed_hosts: list[str], allowed_cidrs: list[str]) -> None:
    try:
        if host_allowed(route.request.url, allowed_hosts, allowed_cidrs):
            route.continue_()
        else:
            route.abort()
    except Exception:
        try:
            route.abort()
        except Exception:
            pass


def _run_map(playwright, spec: dict) -> dict:
    out_dir = Path(spec["out_dir"])
    allowed_hosts = list(spec.get("allowed_hosts") or [])
    allowed_cidrs = list(spec.get("allowed_cidrs") or [])
    timeout_ms = int(spec.get("timeout_ms", 15000))
    launch_args: dict = {"headless": True}
    if spec.get("chromium_path"):
        launch_args["executable_path"] = spec["chromium_path"]
    browser = None
    try:
        browser = playwright.chromium.launch(**launch_args)
        context = browser.new_context(
            ignore_https_errors=True, viewport={"width": 1280, "height": 800}
        )
        context.route(
            "**/*",
            lambda route: _route_handler(route, allowed_hosts, allowed_cidrs),
        )
        page = context.new_page()
        xhr_urls: list[str] = []

        def on_request(request) -> None:
            try:
                if request.resource_type in ("xhr", "fetch"):
                    xhr_urls.append(request.url)
            except Exception:
                pass

        page.on("request", on_request)
        nav_error = None
        try:
            page.goto(spec["url"], wait_until="domcontentloaded", timeout=timeout_ms)
        except Exception as exc:  # noqa: BLE001
            nav_error = str(exc)[:300]
        try:
            page.wait_for_timeout(1200)
        except Exception:
            pass
        data = page.evaluate(
            """() => ({
              title: document.title,
              final_url: location.href,
              links: [...document.querySelectorAll('a[href]')].slice(0, 200).map(a => a.href),
              forms: [...document.forms].slice(0, 50).map(f => ({
                action: f.action || location.href,
                method: (f.method || 'GET').toUpperCase(),
                fields: [...f.elements].slice(0, 30).map(e => ({name: e.name || '', type: e.type || ''})).filter(x => x.name)
              })),
              scripts: [...document.scripts].map(s => s.src).filter(Boolean).slice(0, 50)
            })"""
        )
        if not isinstance(data, dict):
            data = {}
        dom_path = out_dir / "dom.html"
        try:
            dom_path.write_text(page.content(), encoding="utf-8")
        except Exception:
            pass
        screenshot_path = out_dir / "screenshot.png"
        try:
            page.screenshot(path=str(screenshot_path), full_page=True)
        except Exception:
            screenshot_path = Path("")
        internal: list[str] = []
        seen: set[str] = set()
        external_count = 0
        for link in data.get("links") or []:
            link_text = str(link)
            if host_allowed(link_text, allowed_hosts, allowed_cidrs):
                if link_text not in seen:
                    seen.add(link_text)
                    internal.append(link_text)
            else:
                external_count += 1
        xhr_endpoints: list[str] = []
        seen_xhr: set[str] = set()
        for link in xhr_urls:
            if link in seen_xhr:
                continue
            if host_allowed(link, allowed_hosts, allowed_cidrs):
                seen_xhr.add(link)
                xhr_endpoints.append(link)
            if len(xhr_endpoints) >= 60:
                break
        return {
            "ok": True,
            "mode": "map",
            "title": str(data.get("title") or ""),
            "final_url": str(data.get("final_url") or page.url),
            "internal_links": internal,
            "external_links_count": external_count,
            "forms": data.get("forms") or [],
            "scripts": data.get("scripts") or [],
            "xhr_endpoints": xhr_endpoints,
            "screenshot": str(screenshot_path) if str(screenshot_path) else "",
            "dom_path": str(dom_path),
            "nav_error": nav_error,
        }
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass


def _with_param(base_url: str, param: str, payload: str) -> str:
    parts = urlsplit(base_url)
    pairs = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key != param
    ]
    pairs.append((param, payload))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment)
    )


def _run_xss(playwright, spec: dict) -> dict:
    out_dir = Path(spec["out_dir"])
    allowed_hosts = list(spec.get("allowed_hosts") or [])
    allowed_cidrs = list(spec.get("allowed_cidrs") or [])
    timeout_ms = int(spec.get("timeout_ms", 15000))
    base_url = spec["url"]
    param = str(spec.get("param") or "")
    method = str(spec.get("method") or "GET").upper()
    nonce = "tls" + uuid.uuid4().hex
    payloads = [
        f"<svg/onload=alert('{nonce}')>",
        f"<svg/onload=window.__talos_exec='{nonce}'>",
    ]
    launch_args: dict = {"headless": True}
    if spec.get("chromium_path"):
        launch_args["executable_path"] = spec["chromium_path"]
    executed = False
    channel = "none"
    variant_index = -1
    tested_url = base_url
    status = 0
    nav_error = None
    screenshot_path = out_dir / "screenshot.png"
    dom_path = out_dir / "dom.html"
    browser = None
    try:
        browser = playwright.chromium.launch(**launch_args)
        for index, payload in enumerate(payloads):
            context = browser.new_context(
                ignore_https_errors=True, viewport={"width": 1280, "height": 800}
            )
            try:
                context.route(
                    "**/*",
                    lambda route: _route_handler(route, allowed_hosts, allowed_cidrs),
                )
                page = context.new_page()
                fired = {"dialog": False}

                def on_dialog(dialog, fired=fired) -> None:
                    try:
                        if nonce in (dialog.message or ""):
                            fired["dialog"] = True
                    finally:
                        try:
                            dialog.dismiss()
                        except Exception:
                            pass

                page.on("dialog", on_dialog)
                last_status = {"code": 0}

                def on_response(response) -> None:
                    try:
                        if response.request.resource_type == "document":
                            last_status["code"] = int(response.status)
                    except Exception:
                        pass

                page.on("response", on_response)
                try:
                    if method == "GET":
                        tested_url = _with_param(base_url, param, payload)
                        response = page.goto(
                            tested_url,
                            wait_until="domcontentloaded",
                            timeout=timeout_ms,
                        )
                        if response is not None:
                            status = int(response.status)
                    else:
                        tested_url = base_url
                        response = page.goto(
                            base_url,
                            wait_until="domcontentloaded",
                            timeout=timeout_ms,
                        )
                        if response is not None:
                            status = int(response.status)
                        page.evaluate(
                            """(u, k, v) => {
                              const f = document.createElement('form');
                              f.method = 'POST';
                              f.action = u;
                              const i = document.createElement('input');
                              i.name = k;
                              i.value = v;
                              f.appendChild(i);
                              document.body.appendChild(f);
                              f.submit();
                            }""",
                            [base_url, param, payload],
                        )
                        try:
                            page.wait_for_load_state(
                                "domcontentloaded", timeout=timeout_ms
                            )
                        except Exception:
                            pass
                    try:
                        page.wait_for_timeout(1200)
                    except Exception:
                        pass
                except Exception as exc:  # noqa: BLE001
                    nav_error = str(exc)[:300]
                if status == 0 and last_status["code"]:
                    status = last_status["code"]
                window_var = ""
                if not fired["dialog"]:
                    try:
                        window_var = str(
                            page.evaluate("window.__talos_exec || ''") or ""
                        )
                    except Exception:
                        window_var = ""
                if fired["dialog"]:
                    executed = True
                    channel = "dialog"
                    variant_index = index
                elif window_var == nonce:
                    executed = True
                    channel = "window-var"
                    variant_index = index
                try:
                    dom_path.write_text(page.content(), encoding="utf-8")
                except Exception:
                    pass
                try:
                    page.screenshot(path=str(screenshot_path), full_page=True)
                except Exception:
                    screenshot_path = Path("")
                if executed:
                    break
            finally:
                try:
                    context.close()
                except Exception:
                    pass
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
    evidence = {
        "ok": True,
        "mode": "xss",
        "executed": executed,
        "channel": channel,
        "status": status,
        "variant_index": variant_index,
        "url_tested": tested_url,
        "param": param,
        "method": method,
        "nonce_sha256": hashlib.sha256(nonce.encode("utf-8")).hexdigest()[:16],
        "screenshot": str(screenshot_path) if str(screenshot_path) else "",
        "dom_path": str(dom_path),
        "proof_type": "browser_js_execution",
    }
    _write_json(out_dir / "xss-evidence.json", evidence)
    result = dict(evidence)
    result["nav_error"] = nav_error
    return result


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    if len(args) < 2:
        return 2
    spec_path = Path(args[1])
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        out_dir = Path(spec["out_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: req_spec inválido: {exc}", file=sys.stderr)
        return 2
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:  # noqa: BLE001
        _write_json(
            out_dir / "worker-result.json",
            {"ok": False, "error": "browser_launch_failed: " + str(exc)[:400]},
        )
        return 1
    try:
        with sync_playwright() as playwright:
            if spec.get("mode") == "xss":
                result = _run_xss(playwright, spec)
            else:
                result = _run_map(playwright, spec)
    except Exception as exc:  # noqa: BLE001
        result = {
            "ok": False,
            "error": "browser_launch_failed: " + str(exc)[:400],
        }
    _write_json(out_dir / "worker-result.json", result)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
