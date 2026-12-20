"""Salidas: report.json (lo lee VulnTrack), SARIF 2.1.0 (solo Terraform: tiene archivo y línea) y Markdown."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .checks import CHECKS
from .models import SEVERITIES, Finding, rank

REPORT_SCHEMA = "cloudguard-report/1"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SEC_SEV = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
SEV_ES = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja"}


def blocks(findings: list[Finding], fail_on: str) -> bool:
    return any(rank(f.severity) <= rank(fail_on) for f in findings)


def build_report(findings, mode: str, target: str, fail_on: str, regions=None, not_evaluated=None,
                 account=None) -> dict:
    findings = sorted(findings, key=lambda f: (rank(f.severity), f.check_id, f.resource))
    return {
        "schema": REPORT_SCHEMA,
        "report_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cloudguard_version": __version__,
        "mode": mode,
        "target": target,
        "account": account,
        "regions": regions or [],
        "fail_on": fail_on,
        "decision": "blocked" if blocks(findings, fail_on) else "passed",
        "summary": {"total": len(findings),
                    "by_severity": {s: sum(f.severity == s for f in findings) for s in SEVERITIES},
                    "by_check": dict(Counter(f.check_id for f in findings))},
        "not_evaluated": not_evaluated or [],
        "findings": [f.to_dict() for f in findings],
    }


def build_sarif(findings: list[Finding]) -> dict:
    tf = [f for f in findings if f.source == "terraform"]
    ids = sorted({f.check_id for f in tf})
    rules = [{"id": i, "name": i, "shortDescription": {"text": CHECKS[i].title},
              "fullDescription": {"text": CHECKS[i].why},
              "help": {"text": CHECKS[i].fix, "markdown": f"```hcl\n{CHECKS[i].fix}\n```"},
              "properties": {"security-severity": SEC_SEV[CHECKS[i].severity],
                             "tags": ["security", "terraform", CHECKS[i].service]}} for i in ids]
    results = [{"ruleId": f.check_id, "ruleIndex": ids.index(f.check_id), "level": LEVEL[f.severity],
                "message": {"text": f"{f.resource}: {f.evidence}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                    "region": {"startLine": f.line or 1}}}],
                "partialFingerprints": {"cloudguard/v1": f.fingerprint}} for f in tf]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "CloudGuard", "version": __version__,
                                          "informationUri": "https://github.com/carlosatencia27/cloudguard",
                                          "rules": rules}}, "results": results}]}


def build_markdown(report: dict) -> str:
    s = report["summary"]["by_severity"]
    ok = report["decision"] == "passed"
    title = "🟢 CloudGuard: sin hallazgos que bloqueen" if ok else "🔴 CloudGuard: configuración insegura"
    where = "Terraform" if report["mode"] == "terraform" else f"AWS {report.get('account') or ''}".strip()
    lines = ["<!-- cloudguard-report -->", f"### {title}", "",
             f"**{where}** · {report['summary']['total']} hallazgos · bloquea desde severidad **{report['fail_on']}**", "",
             "| Crítica | Alta | Media | Baja |", "|---|---|---|---|",
             f"| {s['critical']} | {s['high']} | {s['medium']} | {s['low']} |", ""]
    if report["findings"]:
        lines += ["| Severidad | Control | Recurso | Evidencia |", "|---|---|---|---|"]
        for f in report["findings"][:40]:
            loc = f" (`{f['file']}:{f['line']}`)" if f.get("file") else ""
            lines.append(f"| {SEV_ES[f['severity']]} | {f['check_id']} {f['title']} | `{f['resource']}`{loc} | {f['evidence']} |")
        lines.append("")
        lines.append("<details><summary>Cómo corregirlo</summary>\n")
        for cid in dict.fromkeys(f["check_id"] for f in report["findings"]):
            c = CHECKS[cid]
            lines += [f"**{cid} · {c.title}**: {c.why}", "", "```hcl", c.fix, "```", ""]
        lines.append("</details>")
    if report["not_evaluated"]:
        lines.append("\n> ⚠️ No evaluado por falta de permisos o errores: " +
                     ", ".join(f"{n['area']} ({n['reason']})" for n in report["not_evaluated"]))
    return "\n".join(lines) + "\n"
