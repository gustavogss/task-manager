#!/usr/bin/env python3
"""Dashboard HTML responsivo com sidebar recolhivel, por ferramenta.

Converte saidas JSON/SARIF de Trivy, Bandit, pip-audit, OWASP ZAP,
Gitleaks, Ruff/reviewdog, SonarQube e CodeQL em um unico HTML
autocontido (stdlib apenas, sem CDN), responsivo, com tema claro/escuro,
filtros por prioridade/ferramenta, busca, cartoes de contagem e uma
secao por ferramenta com achados ordenados por prioridade
(CRITICAL > HIGH > MEDIUM > UNKNOWN > LOW > INFO).

Uso:
    python3 scripts/security_report_html.py \
        --output dashboard.html --title "Dashboard DevSecOps" \
        --targets-json needs.json \
        --trivy trivy-results.json --bandit bandit-output.json \
        --pip-audit pip-audit-report.json --zap report_json.json \
        --gitleaks gitleaks-report.json --ruff ruff.json \
        --sonar sonar-issues.json --codeql codeql.sarif

Arquivos ausentes sao ignorados (registrados no dashboard), para o
resumo consolidado funcionar mesmo quando um job nao gerou artefato.
"""

import argparse
import html
import json
import os
import re
import sys
from collections import Counter, OrderedDict
from datetime import datetime, timezone

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
                  "UNKNOWN": 3, "LOW": 4, "INFO": 5}
SEVERITY_LABEL = {"CRITICAL": "CRÍTICO", "HIGH": "ALTO", "MEDIUM": "MÉDIO",
                  "UNKNOWN": "SEM SEVERIDADE", "LOW": "BAIXO", "INFO": "INFO"}
SEVERITY_COLOR = {"CRITICAL": "#7f1d1d", "HIGH": "#dc2626",
                  "MEDIUM": "#d97706", "UNKNOWN": "#7c3aed",
                  "LOW": "#2563eb", "INFO": "#64748b"}
TOOL_META = OrderedDict([
    ("Trivy", ("03 - HOMOLOGATION", "Scan da imagem Docker / dependências")),
    ("Bandit", ("01 - BUILD", "SAST Python")),
    ("pip-audit", ("01 - BUILD", "SCA dependências Python")),
    ("OWASP ZAP", ("03 - HOMOLOGATION", "DAST baseline")),
    ("Gitleaks", ("01 - BUILD", "Secret scanning")),
    ("Ruff / reviewdog", ("01 - BUILD", "Qualidade e revisão de código")),
    ("SonarQube", ("01 - BUILD", "Qualidade e quality gate")),
    ("CodeQL", ("01 - BUILD", "Análise semântica de segurança")),
])


def norm_severity(value):
    sev = str(value or "UNKNOWN").upper().strip()
    aliases = {"CRITICO": "CRITICAL", "CRÍTICO": "CRITICAL", "ALTO": "HIGH",
               "MEDIO": "MEDIUM", "MÉDIO": "MEDIUM", "BAIXO": "LOW",
               "MODERATE": "MEDIUM", "WARNING": "MEDIUM", "ERROR": "HIGH",
               "NOTE": "LOW", "BLOCKER": "CRITICAL", "MAJOR": "HIGH",
               "MINOR": "LOW", "3": "HIGH", "2": "MEDIUM", "1": "LOW",
               "0": "INFO"}
    sev = aliases.get(sev, sev)
    return sev if sev in SEVERITY_ORDER else "UNKNOWN"


def finding(tool, severity, ident, title, location, installed, fixed,
            detail, url=""):
    return {"tool": tool, "severity": norm_severity(severity),
            "id": str(ident or "-"), "title": str(title or "-"),
            "location": str(location or "-"),
            "installed": str(installed or "-"),
            "fixed": str(fixed or "-"), "detail": str(detail or ""),
            "url": str(url or "")}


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
                vuln.get("Description", ""), vuln.get("PrimaryURL", "")))
        for secret in result.get("Secrets", []) or []:
            out.append(finding(
                "Trivy", secret.get("Severity"), secret.get("RuleID"),
                secret.get("Title"), target, "-", "-",
                f"Linha {secret.get('StartLine', '-')}", ""))
        for mis in result.get("Misconfigurations", []) or []:
            out.append(finding(
                "Trivy", mis.get("Severity"), mis.get("ID"),
                mis.get("Title"), target, "-", "-",
                mis.get("Description", ""), mis.get("PrimaryURL", "")))
    return out


def parse_sarif(data, tool):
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
                score = rule.get("properties", {}).get("security-severity")
                if score:
                    s = float(score)
                    sev = ("CRITICAL" if s >= 9 else "HIGH" if s >= 7
                           else "MEDIUM" if s >= 4 else "LOW")
                else:
                    tags = rule.get("properties", {}).get("tags", [])
                    sev = next((t for t in tags
                                if t.upper() in SEVERITY_ORDER),
                               {"error": "HIGH", "warning": "MEDIUM",
                                "note": "LOW"}.get(res.get("level"),
                                                   "UNKNOWN"))
            loc = ""
            try:
                phys = res["locations"][0]["physicalLocation"]
                loc = phys["artifactLocation"]["uri"]
                line = phys.get("region", {}).get("startLine")
                if line:
                    loc = f"{loc}:{line}"
            except Exception:
                try:
                    loc = res["locations"][0]["message"]["text"]
                except Exception:
                    pass
            title = rule.get("shortDescription", {}).get(
                "text", res.get("ruleId"))
            out.append(finding(
                tool, sev, res.get("ruleId"), title,
                loc or fields.get("Package", ""),
                fields.get("Installed Version"),
                fields.get("Fixed Version"), text,
                rule.get("helpUri", "")))
    return out


def parse_bandit(data):
    return [finding(
        "Bandit", i.get("issue_severity"), i.get("test_id"),
        i.get("test_name") or i.get("issue_text"),
        f"{i.get('filename', '')}:{i.get('line_number', '')}", "-", "-",
        f"{i.get('issue_text', '')} "
        f"(confiança: {i.get('issue_confidence', '-')})",
        i.get("more_info", "")) for i in data.get("results", []) or []]


def parse_pip_audit(data):
    out = []
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    for dep in deps or []:
        for vuln in dep.get("vulns", []) or []:
            fixed = ", ".join(vuln.get("fix_versions", []) or []) or "-"
            aliases = ", ".join(vuln.get("aliases", []) or [])
            out.append(finding(
                "pip-audit", vuln.get("severity", "UNKNOWN"),
                vuln.get("id"),
                f"{dep.get('name', '')} vulnerável"
                + (f" ({aliases})" if aliases else ""),
                dep.get("name", ""), dep.get("version"), fixed,
                vuln.get("description", ""), ""))
    return out


def parse_zap(data):
    out = []
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            instances = alert.get("instances", []) or [{}]
            loc = instances[0].get("uri", site.get("name", ""))
            out.append(finding(
                "OWASP ZAP", alert.get("riskcode"), alert.get("pluginid"),
                alert.get("name") or alert.get("alert"), loc, "-", "-",
                alert.get("desc", "") + " Solução: "
                + alert.get("solution", ""),
                alert.get("reference", "").split("\n")[0]))
    return out


def parse_gitleaks(data):
    items = data if isinstance(data, list) else data.get("findings", [])
    return [finding(
        "Gitleaks", "HIGH", i.get("RuleID") or i.get("rule"),
        i.get("Description") or "Segredo detectado",
        f"{i.get('File', '')}:{i.get('StartLine', '')}", "-", "-",
        f"Commit {str(i.get('Commit', ''))[:12]} · "
        f"{i.get('Author', '')} · segredo mascarado no relatório",
        "") for i in items or []]


def parse_ruff(data):
    # ruff --output-format=json (lista) ou rdjson do reviewdog
    out = []
    critical = ("E9", "F63", "F7", "F82")
    if isinstance(data, dict) and "diagnostics" in data:
        for d in data["diagnostics"]:
            code = (d.get("code") or {}).get("value", "")
            loc = d.get("location", {})
            rng = loc.get("range", {}).get("start", {})
            sev = {"ERROR": "HIGH", "WARNING": "MEDIUM",
                   "INFO": "LOW"}.get(d.get("severity"), "MEDIUM")
            out.append(finding(
                "Ruff / reviewdog", sev, code, d.get("message"),
                f"{loc.get('path', '')}:{rng.get('line', '')}",
                "-", "-", "", (d.get("code") or {}).get("url", "")))
        return out
    for i in data if isinstance(data, list) else []:
        code = i.get("code") or ""
        loc = i.get("location") or {}
        out.append(finding(
            "Ruff / reviewdog",
            "HIGH" if code.startswith(critical) else "MEDIUM",
            code, i.get("message"),
            f"{i.get('filename', '')}:{loc.get('row', '')}",
            "-", "-", i.get("fix", {}).get("message", "")
            if isinstance(i.get("fix"), dict) else "",
            i.get("url", "")))
    return out


def parse_sonar(data):
    issues = data.get("issues", []) if isinstance(data, dict) else data
    return [finding(
        "SonarQube", i.get("severity"), i.get("rule"),
        i.get("message"), f"{i.get('component', '')}:{i.get('line', '')}",
        "-", "-", f"Tipo: {i.get('type', '-')} · "
        f"Status: {i.get('status', '-')}", "")
        for i in issues or []]


def parse_evidence(path, tool):
    """Evidencia generica (log/texto/json/xml): vira secao do dashboard.

    Linhas com ERROR/FAIL/CRITICAL/HIGH etc. viram riscos por
    prioridade; o conteudo completo vai no detalhe (truncado).
    """
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except Exception as exc:
        return [finding(tool, "UNKNOWN", path, "Evidencia nao lida",
                        path, "-", "-", str(exc))]
    out = []
    patterns = [("CRITICAL", r"\b(CRITICAL|CRITICO)\b"),
                ("HIGH", r"\b(HIGH|ERROR|FAILED|FAILURE|Traceback)\b"),
                ("MEDIUM", r"\b(MEDIUM|WARNING|WARN)\b"),
                ("LOW", r"\b(LOW|INFO)\b")]
    for line in text.splitlines():
        for sev, pat in patterns:
            if re.search(pat, line, re.I):
                out.append(finding(tool, sev, os.path.basename(path),
                                   line.strip()[:180], path,
                                   "-", "-", line.strip()[:500]))
                break
        if len(out) >= 200:
            break
    if not out:
        out.append(finding(tool, "INFO", os.path.basename(path),
                           "Evidencia registrada sem riscos",
                           path, "-", "-", text[:2000]))
    return out


PARSERS = {
    "trivy": lambda d: parse_sarif(d, "Trivy") if "runs" in d
    else parse_trivy_json(d),
    "bandit": parse_bandit,
    "pip_audit": parse_pip_audit,
    "zap": parse_zap,
    "gitleaks": parse_gitleaks,
    "ruff": parse_ruff,
    "sonar": parse_sonar,
    "codeql": lambda d: parse_sarif(d, "CodeQL"),
}


def esc(value):
    return html.escape(str(value), quote=True)


CSS = """
*{box-sizing:border-box}html{scroll-behavior:smooth}
:root{--bg:#f1f5f9;--surface:#fff;--text:#0f172a;--muted:#64748b;
--border:#e2e8f0;--head:#0f172a;--head-text:#fff;--chip:#e2e8f0}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){
--bg:#020617;--surface:#0f172a;--text:#f1f5f9;--muted:#94a3b8;
--border:#1e293b;--head:#020617;--chip:#1e293b}}
:root[data-theme=dark]{--bg:#020617;--surface:#0f172a;--text:#f1f5f9;
--muted:#94a3b8;--border:#1e293b;--head:#020617;--chip:#1e293b}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
margin:0;background:var(--bg);color:var(--text)}
.wrap{max-width:1280px;margin:0 auto;padding:20px 16px 48px}
header.top{background:var(--head);color:var(--head-text);
border-radius:16px;padding:22px;margin-bottom:16px}
header.top h1{margin:0 0 6px;font-size:clamp(1.25rem,3vw,1.9rem)}
header.top p{margin:0;opacity:.85;font-size:.92rem}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;
margin:14px 0}
.toolbar input,.toolbar select,.toolbar button{padding:10px 12px;
border:1px solid var(--border);border-radius:10px;background:var(--surface);
color:var(--text);font-size:.95rem}
.toolbar input{flex:1 1 220px}.toolbar button{cursor:pointer}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
gap:12px;margin:14px 0}
.card{background:var(--surface);border:1px solid var(--border);
border-radius:14px;padding:16px;text-align:center;cursor:pointer;
border-top:6px solid var(--chip);transition:transform .12s}
.card:hover{transform:translateY(-2px)}.card.active{outline:3px solid #38bdf8}
.card .num{font-size:2.1rem;font-weight:800;line-height:1}
.card .lbl{font-size:.8rem;font-weight:700;margin-top:6px}
.card small{color:var(--muted)}
.targets{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));
gap:12px;margin:14px 0}
.target{background:var(--surface);border:1px solid var(--border);
border-radius:14px;padding:14px 16px;display:flex;justify-content:space-between;
gap:10px;align-items:center;font-weight:700}
.badge{color:#fff;border-radius:999px;padding:3px 10px;font-weight:800;
font-size:.72rem;white-space:nowrap}
.result-success{background:#15803d}.result-failure{background:#b91c1c}
.result-skipped{background:#64748b}.result-cancelled{background:#b45309}
.result-unknown{background:#7c3aed}
nav.tools{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}
nav.tools a{background:var(--surface);border:1px solid var(--border);
color:var(--text);text-decoration:none;border-radius:999px;
padding:8px 14px;font-size:.9rem;font-weight:600}
section.tool{background:var(--surface);border:1px solid var(--border);
border-radius:16px;padding:18px;margin:16px 0}
section.tool h2{margin:0;font-size:1.2rem}
.tool-head{display:flex;flex-wrap:wrap;justify-content:space-between;
gap:10px;align-items:start;margin-bottom:12px}
.muted{color:var(--muted);font-size:.9rem}
.mini{display:flex;gap:6px;flex-wrap:wrap}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;
border:1px solid var(--border);border-radius:12px}
table{border-collapse:collapse;width:100%;min-width:760px}
th,td{border-bottom:1px solid var(--border);padding:10px;
text-align:left;vertical-align:top;font-size:.9rem;word-break:break-word}
th{background:var(--head);color:var(--head-text);position:sticky;top:0}
tr:last-child td{border-bottom:0}
.ok{color:#16a34a;font-weight:700}
.hidden{display:none!important}
@media(max-width:640px){.wrap{padding:12px 10px 36px}
header.top{padding:16px;border-radius:12px}
table{min-width:0}thead{display:none}
tr{display:block;border-bottom:2px solid var(--border);padding:8px}
td{display:block;border:0;padding:4px 6px}
td::before{content:attr(data-label)": ";font-weight:700;color:var(--muted)}
td:first-child{display:none}}
/* Sidebar recolhivel (abre/fecha) */
.layout{display:flex;min-height:100vh}
aside.sidebar{width:290px;flex:0 0 290px;background:var(--head);
color:var(--head-text);padding:18px 14px;position:sticky;top:0;
height:100vh;overflow-y:auto;transition:margin .25s ease,transform .25s ease;
z-index:40}
body.sidebar-collapsed aside.sidebar{margin-left:-290px}
aside.sidebar h2{font-size:1rem;margin:4px 6px 12px}
aside.sidebar a{display:flex;justify-content:space-between;gap:8px;
color:var(--head-text);text-decoration:none;padding:10px;border-radius:10px;
font-size:.92rem;font-weight:600}
aside.sidebar a:hover{background:rgba(148,163,184,.25)}
aside.sidebar .counts{font-size:.75rem;opacity:.9;white-space:nowrap}
main.content{flex:1;min-width:0}
.topbar{position:sticky;top:0;z-index:30;display:flex;gap:12px;
align-items:center;padding:12px 16px;background:var(--surface);
border-bottom:1px solid var(--border)}
#sidebar-toggle{font-size:1.25rem;line-height:1;padding:9px 13px;
border:1px solid var(--border);border-radius:10px;background:var(--surface);
color:var(--text);cursor:pointer}
.overlay{display:none}
@media(max-width:860px){
 aside.sidebar{position:fixed;left:0;top:0;transform:translateX(-100%);
 box-shadow:0 0 40px rgba(0,0,0,.45)}
 body.sidebar-open aside.sidebar{transform:translateX(0)}
 body.sidebar-collapsed aside.sidebar{margin-left:0}
 .overlay{display:block;position:fixed;inset:0;background:rgba(2,6,23,.55);
 z-index:35;opacity:0;pointer-events:none;transition:opacity .25s}
 body.sidebar-open .overlay{opacity:1;pointer-events:auto}
}

"""

JS = """
const toggle=document.getElementById('sidebar-toggle');
function setSidebar(open){
 document.body.classList.toggle('sidebar-open',open);
 document.body.classList.toggle('sidebar-collapsed',!open);
 toggle.setAttribute('aria-expanded',String(open));
}
toggle.addEventListener('click',()=>{
 const open=document.body.classList.contains('sidebar-open')||
  !document.body.classList.contains('sidebar-collapsed');
 setSidebar(!open);
});
document.getElementById('overlay').addEventListener('click',()=>setSidebar(false));
document.querySelectorAll('aside.sidebar a').forEach(a=>{
 a.addEventListener('click',()=>{
  if(innerWidth<=860)setSidebar(false);
 });
});
if(innerWidth<=860)setSidebar(false);
const q=document.getElementById('search'),fp=document.getElementById('f-priority'),
ft=document.getElementById('f-tool');
function apply(){
 const term=q.value.toLowerCase(),p=fp.value,t=ft.value;
 document.querySelectorAll('section.tool').forEach(sec=>{
  let visible=0;
  sec.querySelectorAll('tbody tr').forEach(row=>{
   const show=(!p||row.dataset.severity===p)&&
    (!t||sec.dataset.tool===t)&&
    (!term||row.textContent.toLowerCase().includes(term));
   row.classList.toggle('hidden',!show);if(show)visible++;
  });
  sec.classList.toggle('hidden',visible===0&&sec.dataset.empty!=='1'||(!!t&&sec.dataset.tool!==t));
  const c=sec.querySelector('.visible-count');
  if(c)c.textContent=visible+' exibido(s)';
 });
 document.querySelectorAll('.card[data-severity]').forEach(card=>{
  card.classList.toggle('active',fp.value===card.dataset.severity);
 });
}
[q,fp,ft].forEach(el=>el.addEventListener('input',apply));
document.querySelectorAll('.card[data-severity]').forEach(card=>{
 card.addEventListener('click',()=>{
  fp.value=fp.value===card.dataset.severity?'':card.dataset.severity;apply();
 });
});
document.getElementById('theme').addEventListener('click',()=>{
 const r=document.documentElement;
 const dark=r.dataset.theme==='dark'||
  (!r.dataset.theme&&matchMedia('(prefers-color-scheme: dark)').matches);
 r.dataset.theme=dark?'light':'dark';
});
document.querySelectorAll('[data-filter-priority]').forEach(a=>{
 a.addEventListener('click',e=>{e.preventDefault();
  fp.value=fp.value===a.dataset.filterPriority?'':a.dataset.filterPriority;
  apply();if(innerWidth<=860)setSidebar(false);});
});
apply();
"""


def render(title, findings, targets, missing, tools_present, artifact=""):
    findings = sorted(findings, key=lambda f: (
        SEVERITY_ORDER[f["severity"]], f["tool"], f["id"]))
    counts = Counter(f["severity"] for f in findings)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    by_tool = OrderedDict((tool, []) for tool in TOOL_META)
    for item in findings:
        by_tool.setdefault(item["tool"], []).append(item)
    # Secoes: ferramentas com dados + as solicitadas sem achados/arquivo
    sections_tools = [t for t in TOOL_META
                      if by_tool.get(t) or t in tools_present]
    sections_tools += [t for t in by_tool
                       if t not in sections_tools and by_tool.get(t)]
    sections_tools += [t for t in tools_present
                       if t not in sections_tools]

    cards = "".join(
        f'<div class="card" data-severity="{sev}" '
        f'style="border-top-color:{SEVERITY_COLOR[sev]}" '
        f'title="Filtrar por {SEVERITY_LABEL[sev]}">'
        f'<div class="num">{counts.get(sev, 0)}</div>'
        f'<div class="lbl">{SEVERITY_LABEL[sev]}<br>'
        f"<small>{sev}</small></div></div>"
        for sev in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get))

    targets_html = ""
    if targets:
        targets_html = '<div class="targets">' + "".join(
            f'<div class="target"><span>{esc(label)}</span>'
            f'<span class="badge result-{esc(result)}">'
            f"{esc(result)}</span></div>"
            for label, result in targets) + "</div>"

    def anchor_of(t):
        return re.sub(r"[^a-z0-9]+", "-", t.lower()).strip("-")
    nav = ""
    for t in sections_tools:
        tc = Counter(i["severity"] for i in by_tool.get(t, []))
        counts_txt = " · ".join(
            f"{SEVERITY_LABEL[sev]} {tc[sev]}"
            for sev in sorted(tc, key=SEVERITY_ORDER.get)) or "sem riscos"
        nav += (f'<a href="#tool-{esc(anchor_of(t))}">'
                f"<span>{esc(t)}</span>"
                f'<span class="counts">{len(by_tool.get(t, []))}<br>'
                f"{esc(counts_txt)}</span></a>")
    tool_options = "".join(
        f'<option value="{esc(t)}">{esc(t)}</option>'
        for t in sections_tools)
    priority_options = "".join(
        f'<option value="{sev}">{SEVERITY_LABEL[sev]}</option>'
        for sev in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get))

    sections = []
    for tool in sections_tools:
        items = sorted(by_tool.get(tool, []), key=lambda f: (
            SEVERITY_ORDER[f["severity"]], f["id"]))
        target, desc = TOOL_META.get(tool, ("", ""))
        mini_counts = Counter(i["severity"] for i in items)
        mini = "".join(
            f'<span class="badge" style="background:{SEVERITY_COLOR[s]}">'
            f"{SEVERITY_LABEL[s]} {mini_counts[s]}</span>"
            for s in sorted(mini_counts, key=SEVERITY_ORDER.get))
        anchor = re.sub(r"[^a-z0-9]+", "-", tool.lower()).strip("-")
        if items:
            rows = []
            for idx, item in enumerate(items, 1):
                sev = item["severity"]
                ident = esc(item["id"])
                if item["url"].startswith("http"):
                    ident = f'<a href="{esc(item["url"])}">{ident}</a>'
                detail = (f"<br><small class='muted'>"
                          f"{esc(item['detail'][:500])}</small>"
                          if item["detail"] else "")
                rows.append(
                    f'<tr data-severity="{sev}"><td>{idx}</td>'
                    f'<td data-label="Prioridade"><span class="badge" '
                    f'style="background:{SEVERITY_COLOR[sev]}">'
                    f"{SEVERITY_LABEL[sev]}</span></td>"
                    f'<td data-label="ID">{ident}</td>'
                    f'<td data-label="Risco">{esc(item["title"])}{detail}</td>'
                    f'<td data-label="Local/Pacote">'
                    f'{esc(item["location"])}</td>'
                    f'<td data-label="Instalada">{esc(item["installed"])}</td>'
                    f'<td data-label="Corrigida">{esc(item["fixed"])}</td>'
                    "</tr>")
            body = (
                '<div class="table-wrap"><table><thead><tr><th>#</th>'
                "<th>Prioridade</th><th>ID</th><th>Risco</th>"
                "<th>Local/Pacote</th><th>Versão instalada</th>"
                "<th>Versão corrigida</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table></div>")
            empty = "0"
        else:
            body = ('<p class="ok">Nenhum risco encontrado por esta '
                    "ferramenta nesta execução.</p>")
            empty = "1"
        sections.append(
            f'<section class="tool" id="tool-{esc(anchor)}" '
            f'data-tool="{esc(tool)}" data-empty="{empty}">'
            '<div class="tool-head"><div>'
            f"<h2>{esc(tool)}</h2>"
            f'<div class="muted">{esc(target)} · {esc(desc)} · '
            f'<span class="visible-count">{len(items)} exibido(s)</span>'
            "</div></div>"
            f'<div class="mini">{mini}</div></div>{body}</section>')

    missing_html = ""
    if missing:
        items = "".join(f"<li>{esc(m)}</li>" for m in missing)
        missing_html = (
            '<section class="tool"><h2>Relatórios não encontrados</h2>'
            "<p class='muted'>Ferramentas sem artefato nesta execução "
            "(job pulado, sem configuração ou falha anterior):</p>"
            f"<ul>{items}</ul></section>")

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>{CSS}</style>
</head>
<body>
<div class="layout">
<aside class="sidebar" id="sidebar" aria-label="Ferramentas e prioridades">
<h2>Ferramentas</h2>
<nav class="side-tools">{nav}</nav>
<h2 style="margin-top:20px">Prioridades</h2>
<div class="side-tools">{''.join(f'<a href="#" data-filter-priority="{sev}"><span>{SEVERITY_LABEL[sev]}</span><span class="counts">{counts.get(sev,0)}</span></a>' for sev in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get))}</div>
</aside>
<div class="overlay" id="overlay"></div>
<main class="content">
<div class="topbar">
<button id="sidebar-toggle" type="button" aria-expanded="true"
 aria-controls="sidebar" aria-label="Abrir ou fechar sidebar">&#9776;</button>
<strong>{esc(title)}</strong>
</div>
<div class="wrap">
<header class="top">
<h1>{esc(title)}</h1>
<p>Dashboard DevSecOps por ferramenta · {len(findings)} risco(s) ·
ordenados por prioridade: CRÍTICO &gt; ALTO &gt; MÉDIO &gt;
SEM SEVERIDADE &gt; BAIXO &gt; INFO · gerado em {generated}.
Os gates da pipeline não são alterados por este dashboard.</p>
</header>
{targets_html}
<div class="cards">{cards}</div>
<div class="toolbar">
<input id="search" type="search" placeholder="Buscar por CVE, pacote, arquivo..." aria-label="Buscar">
<select id="f-priority" aria-label="Filtrar por prioridade">
<option value="">Todas as prioridades</option>{priority_options}</select>
<select id="f-tool" aria-label="Filtrar por ferramenta">
<option value="">Todas as ferramentas</option>{tool_options}</select>
<button id="theme" type="button">Tema claro/escuro</button>
</div>
<nav class="tools">{nav}</nav>
{''.join(sections)}
{missing_html}
</div>
</main>
</div>
<script>{JS}</script>
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--title", default="Dashboard de segurança")
    for name in ("trivy", "bandit", "pip-audit", "zap", "gitleaks",
                 "ruff", "sonar", "codeql"):
        parser.add_argument(f"--{name}", action="append", default=[],
                            dest=name.replace("-", "_"),
                            help=f"relatório {name} (repetível)")
    parser.add_argument("--targets-json", default="")
    parser.add_argument("--artifact", default="",
                        help="nome do artefato (exibido no dashboard)")
    parser.add_argument("--evidence", action="append", default=[],
                        help="evidencia generica no formato Ferramenta=caminho "
                             "(log/texto/json/xml, repetivel)")
    args = parser.parse_args(argv)

    tool_names = {"trivy": "Trivy", "bandit": "Bandit",
                  "pip_audit": "pip-audit", "zap": "OWASP ZAP",
                  "gitleaks": "Gitleaks", "ruff": "Ruff / reviewdog",
                  "sonar": "SonarQube", "codeql": "CodeQL"}
    findings, missing, tools_present = [], [], set()
    for kind, tool in tool_names.items():
        for path in getattr(args, kind):
            tools_present.add(tool)
            if not path or not os.path.isfile(path):
                missing.append(f"{tool}: {path}")
                continue
            try:
                findings.extend(PARSERS[kind](load_json(path)))
            except Exception as exc:
                missing.append(f"{tool}: {path} (erro de leitura: {exc})")

    for spec in args.evidence:
        tool, _, path = spec.partition("=")
        tool = tool.strip() or "Evidencias"
        tools_present.add(tool)
        if not path or not os.path.isfile(path):
            missing.append(f"{tool}: {path}")
            continue
        findings.extend(parse_evidence(path, tool))

    targets = []
    if args.targets_json and os.path.isfile(args.targets_json):
        raw = load_json(args.targets_json)
        labels = {"build-gate": "01 - BUILD",
                  "development-gate": "02 - DEVELOPMENT",
                  "homologation-gate": "03 - HOMOLOGATION",
                  "deploy": "04 - PRODUCTION · Deploy",
                  "monitoring": "04 - PRODUCTION · Monitoring"}
        for job, label in labels.items():
            value = raw.get(job, {})
            result = (value.get("result", "unknown")
                      if isinstance(value, dict) else value)
            targets.append((label, str(result)))

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render(args.title, findings, targets, missing,
                        tools_present, artifact=args.artifact))
    print(f"{args.output}: {len(findings)} risco(s) por prioridade, "
          f"{len(tools_present)} ferramenta(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
