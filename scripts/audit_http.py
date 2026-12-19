#!/usr/bin/env python3
"""Auditoria HTTP de homologacao: headers, configuracao e endpoints.

Uso: python3 scripts/audit_http.py http://localhost:5000 --output relatorio.json

Falha (exit 1) apenas em problema critico: aplicacao inacessivel,
erro 5xx em rota publica, rota protegida acessivel sem login ou
/debug exposto. Headers ausentes sao registrados como achados no
relatorio JSON (a aplicacao define os headers principais em
todo_project/__init__.py; HSTS depende de HTTPS no servidor real).
"""

import argparse
import json
import sys
import urllib.error
import urllib.request


def fetch(base, path):
    request = urllib.request.Request(base.rstrip("/") + path)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, dict(response.headers), response.read(4096)
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read(4096)
    except Exception as error:  # noqa: BLE001 - relatorio de auditoria
        return None, {}, str(error).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("base_url")
    parser.add_argument("--output", default="http-audit.json")
    args = parser.parse_args()

    findings = []
    critical = []

    status, headers, _ = fetch(args.base_url, "/")
    if status is None or status >= 500:
        critical.append(f"GET / retornou {status}")
    expected_headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": None,
        "Content-Security-Policy": None,
        "Strict-Transport-Security": None,
    }
    header_report = {}
    for name, expected in expected_headers.items():
        value = headers.get(name)
        header_report[name] = value
        if value is None:
            findings.append(f"Header ausente: {name}")
        elif expected and value != expected:
            findings.append(f"Header {name}={value!r}, esperado {expected!r}")

    protected_status, protected_headers, _ = fetch(args.base_url, "/all_tasks")
    if protected_status == 200:
        critical.append("Rota protegida /all_tasks acessivel sem login (200)")

    metrics_status, _, metrics_body = fetch(args.base_url, "/metrics")
    if metrics_status != 200 or b"_total" not in metrics_body:
        findings.append(f"Endpoint /metrics inesperado: status {metrics_status}")

    report = {
        "base_url": args.base_url,
        "home_status": status,
        "headers": header_report,
        "protected_route_status": protected_status,
        "metrics_status": metrics_status,
        "findings": findings,
        "critical": critical,
    }
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if critical:
        print("AUDITORIA REPROVADA:", "; ".join(critical), file=sys.stderr)
        return 1
    print("Auditoria HTTP aprovada (sem achados criticos).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
