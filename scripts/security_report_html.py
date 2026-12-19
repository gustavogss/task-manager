#!/usr/bin/env python3
"""Gera relatorio HTML de riscos ordenado por prioridade (severidade).

Converte saidas JSON/SARIF de Trivy, Bandit e pip-audit em uma unica
pagina HTML (stdlib apenas, sem dependencias), com os achados ordenados
CRITICAL > HIGH > MEDIUM > UNKNOWN > LOW > INFO. Tambem aceita um JSON
de targets (resultado dos gates) para o resumo consolidado da pipeline.

Uso:
    python3 scripts/security_report_html.py \
        --output relatorio.html --title "03 - HOMOLOGATION - Trivy" \
        --trivy trivy-results.json
    python3 scripts/security_report_html.py \
        --output pipeline-summary.html --targets-json needs.json \
        --bandit bandit-output.json --pip-audit pip-audit-report.json \
        --trivy trivy-results.json

Arquivos ausentes sao ignorados (registrados no relatorio), para o
resumo consolidado funcionar mesmo quando um job nao gerou artefato.
"""

import argparse
import html
import json
import os
import re
import sys
from datetime import datetime, timezone

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "UNKNOWN": 3,
    "LOW": 4,
    "INFO": 5,
}
SEVERITY_LABEL = {
    "CRITICAL": "CRITICO",
    "HIGH": "ALTO",
    "MEDIUM": "MEDIO",
    "UNKNOWN": "SEM SEVERIDADE",
    "LOW": "BAIXO",
    "INFO": "INFO",
}
SEVERITY_COLOR = {
    "CRITICAL": "#7f1d1d",
    "HIGH": "#b91c1c",
    "MEDIUM": "#b45309",
    "UNKNOWN": "#6d28d9",
    "LOW": "#1d4ed8",
    "INFO": "#475569",
}


def norm_severity(value):
    sev = str(value or "UNKNOWN").upper().strip()
    aliases = {"CRITICO": "CRITICAL", "ALTO": "HIGH", "MEDIO": "MEDIUM",
               "BAIXO": "LOW", "MODERATE": "MEDIUM", "WARNING": "MEDIUM",
               "ERROR": "HIGH", "NOTE": "LOW"}
    sev = aliases.get(sev, sev)
    return sev if sev in SEVERITY_ORDER else "UNKNOWN"


def finding(tool, severity, ident, title, location, installed, fixed, detail, url=""):
    return {
        "tool": tool,
        "severity": norm_severity(severity),
        "id": str(ident or "-"),
        "title": str(title or "-"),
        "location": str(location or "-"),
        "installed": str(installed or "-"),
        "fixed": str(fixed or "-"),
        "detail": str(detail or ""),
        "url": str(url or ""),
    }


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def parse_trivy_json(data):
    out = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities", []) or []:
            out.append(finding(
                "Trivy", vuln.get("Severity"), vuln.get("VulnerabilityID"),
                vuln.get("Title") or vuln.get("VulnerabilityID"),
                f"{target} · {vuln.get('PkgName', '')}".strip(" ·"),
                vuln.get("InstalledVersion"), vuln.get("FixedVersion"),
                vuln.get("Description", ""), vuln.get("PrimaryURL", ""),
            ))
        for secret in result.get("Secrets", []) or []:
            out.append(finding(
                "Trivy (secret)", secret.get("Severity"), secret.get("RuleID"),
                secret.get("Title"), target, "-", "-",
                f"Linha {secret.get('StartLine', '-')}", "",
            ))
    return out


def parse_trivy_sarif(data):
    out = []
    for run in data.get("runs", []) or []:
        rules = {r.get("id"): r for r in
                 run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []) or []:
            text = res.get("message", {}).get("text", "")
            fields = dict(re.findall(r"^([^:\n]+):\s*(.+)$", text, re.M))
            rule = rules.get(res.get("ruleId"), {})
            sev = fields.get("Severity")
            if not sev:
                tags = rule.get("properties", {}).get("tags", [])
                sev = next((t for t in tags if t.upper() in SEVERITY_ORDER),
                           {"error": "HIGH", "warning": "MEDIUM",
                            "note": "LOW"}.get(res.get("level"), "UNKNOWN"))
            loc = ""
            try:
                loc = res["locations"][0]["message"]["text"]
            except Exception:
                pass
            title = rule.get("shortDescription", {}).get("text", res.get("ruleId"))
            out.append(finding(
                "Trivy", sev, res.get("ruleId"), title,
                loc or fields.get("Package", ""),
                fields.get("Installed Version"), fields.get("Fixed Version"),
                text, "",
            ))
    return out


def parse_bandit(data):
    out = []
    for item in data.get("results", []) or []:
        out.append(finding(
            "Bandit", item.get("issue_severity"), item.get("test_id"),
            item.get("test_name") or item.get("issue_text"),
            f"{item.get('filename', '')}:{item.get('line_number', '')}",
            "-", "-",
            f"{item.get('issue_text', '')} "
            f"(confianca: {item.get('issue_confidence', '-')})",
            item.get("more_info", ""),
        ))
    return out


def parse_pip_audit(data):
    out = []
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    for dep in deps or []:
        for vuln in dep.get("vulns", []) or []:
            fixed = ", ".join(vuln.get("fix_versions", []) or []) or "-"
            aliases = ", ".join(vuln.get("aliases", []) or [])
            out.append(finding(
                "pip-audit", vuln.get("severity", "UNKNOWN"), vuln.get("id"),
                f"{dep.get('name', '')} vulneravel"
                + (f" ({aliases})" if aliases else ""),
                dep.get("name", ""), dep.get("version"), fixed,
                vuln.get("description", ""), "",
            ))
    return out


PARSERS = {
    "trivy": lambda d: parse_trivy_sarif(d) if "runs" in d else parse_trivy_json(d),
    "bandit": parse_bandit,
    "pip_audit": parse_pip_audit,
}


def esc(value):
    return html.escape(str(value), quote=True)


def render(title, findings, targets, missing):
    findings = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f["severity"]], f["tool"], f["id"]),
    )
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for item in findings:
        counts[item["severity"]] += 1
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    cards = "".join(
        f'<div class="card" style="border-top:6px solid {SEVERITY_COLOR[sev]}">'
        f'<div class="num">{counts[sev]}</div>'
        f'<div class="lbl">{SEVERITY_LABEL[sev]}<br><small>{sev}</small></div></div>'
        for sev in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get)
    )

    targets_html = ""
    if targets:
        rows = "".join(
            f"<tr><td>{esc(label)}</td>"
            f'<td><span class="badge result-{esc(result)}">{esc(result)}</span></td></tr>'
            for label, result in targets
        )
        targets_html = (
            "<h2>Targets da pipeline</h2><table><thead><tr><th>Target</th>"
            f"<th>Resultado</th></tr></thead><tbody>{rows}</tbody></table>"
        )

    if findings:
        rows = []
        for i, item in enumerate(findings, 1):
            sev = item["severity"]
            ident = esc(item["id"])
            if item["url"].startswith("http"):
                ident = f'<a href="{esc(item["url"])}">{ident}</a>'
            rows.append(
                "<tr>"
                f"<td>{i}</td>"
                f'<td><span class="badge" style="background:{SEVERITY_COLOR[sev]}">'
                f"{SEVERITY_LABEL[sev]}</span></td>"
                f"<td>{esc(item['tool'])}</td><td>{ident}</td>"
                f"<td>{esc(item['title'])}"
                + (f"<br><small>{esc(item['detail'][:400])}</small>"
                   if item["detail"] else "")
                + "</td>"
                f"<td>{esc(item['location'])}</td>"
                f"<td>{esc(item['installed'])}</td>"
                f"<td>{esc(item['fixed'])}</td></tr>"
            )
        table = (
            "<h2>Riscos por prioridade</h2><table><thead><tr><th>#</th>"
            "<th>Prioridade</th><th>Ferramenta</th><th>ID</th><th>Risco</th>"
            "<th>Local/Pacote</th><th>Versao instalada</th>"
            "<th>Versao corrigida</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    else:
        table = ('<h2>Riscos por prioridade</h2><p class="ok">'
                 "Nenhum risco encontrado nos relatorios analisados.</p>")

    missing_html = ""
    if missing:
        items = "".join(f"<li>{esc(m)}</li>" for m in missing)
        missing_html = (
            "<h2>Relatorios nao encontrados</h2><p>Estes arquivos nao "
            f"estavam disponiveis nesta execucao:</p><ul>{items}</ul>"
        )

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#0f172a;background:#f8fafc}}
h1{{font-size:1.5rem}} h2{{margin-top:2rem;font-size:1.15rem}}
small{{color:#64748b}} .ok{{color:#15803d;font-weight:600}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:.5rem;padding:1rem 1.25rem;min-width:7rem;text-align:center}}
.num{{font-size:2rem;font-weight:700}} .lbl{{font-size:.8rem;font-weight:600}}
table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{border:1px solid #e2e8f0;padding:.5rem .6rem;text-align:left;vertical-align:top;font-size:.9rem}}
th{{background:#0f172a;color:#fff}}
.badge{{color:#fff;border-radius:.375rem;padding:.15rem .5rem;font-weight:700;font-size:.75rem;white-space:nowrap}}
.result-success{{background:#15803d}} .result-failure{{background:#b91c1c}}
.result-skipped{{background:#64748b}} .result-cancelled{{background:#b45309}}
</style>
</head>
<body>
<h1>{esc(title)}</h1>
<p><small>Gerado em {generated} · {len(findings)} risco(s), ordenados por
prioridade: CRITICO &gt; ALTO &gt; MEDIO &gt; SEM SEVERIDADE &gt; BAIXO &gt; INFO.
Gates da pipeline nao sao alterados por este relatorio.</small></p>
<div class="cards">{cards}</div>
{targets_html}
{table}
{missing_html}
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--title", default="Relatorio de seguranca")
    parser.add_argument("--trivy", action="append", default=[],
                        help="JSON ou SARIF do Trivy (repetivel)")
    parser.add_argument("--bandit", action="append", default=[])
    parser.add_argument("--pip-audit", action="append", default=[],
                        dest="pip_audit")
    parser.add_argument("--targets-json", default="",
                        help="JSON {job: {result: ...}} ou {label: result}")
    args = parser.parse_args(argv)

    findings, missing = [], []
    for kind in ("trivy", "bandit", "pip_audit"):
        for path in getattr(args, kind):
            if not path or not os.path.isfile(path):
                missing.append(path)
                continue
            try:
                findings.extend(PARSERS[kind](load_json(path)))
            except Exception as exc:  # relatorio nao pode quebrar o job
                missing.append(f"{path} (erro de leitura: {exc})")

    targets = []
    if args.targets_json and os.path.isfile(args.targets_json):
        raw = load_json(args.targets_json)
        labels = {
            "build-gate": "01 - BUILD",
            "development-gate": "02 - DEVELOPMENT",
            "homologation-gate": "03 - HOMOLOGATION",
            "deploy": "04 - PRODUCTION - Deploy",
            "monitoring": "04 - PRODUCTION - Monitoring",
        }
        for job, label in labels.items():
            value = raw.get(job, {})
            result = value.get("result", "unknown") if isinstance(value, dict) else value
            targets.append((label, str(result)))

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render(args.title, findings, targets, missing))
    print(f"{args.output}: {len(findings)} risco(s) por prioridade")
    return 0


if __name__ == "__main__":
    sys.exit(main())
