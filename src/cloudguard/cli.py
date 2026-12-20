"""CLI de CloudGuard. Códigos: 0 = sin bloqueos, 1 = error, 2 = hay hallazgos desde --fail-on."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, NoCredentialsError

from . import __version__
from .aws import scan_account
from .checks import CHECKS
from .lab import LabError, deploy_insecure, remediate
from .models import SEVERITIES
from .report import blocks, build_markdown, build_report, build_sarif
from .terraform import TerraformError, load_project, scan_project

POLICY_FILE = Path(__file__).parent / "readonly-policy.json"


def _write(report: dict, out: Path, sarif: dict | None):
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md = build_markdown(report)
    (out / "report.md").write_text(md, encoding="utf-8")
    if sarif:
        (out / "cloudguard.sarif").write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    s = report["summary"]["by_severity"]
    print(f"[cloudguard] {report['decision'].upper()} · {report['summary']['total']} hallazgos "
          f"(críticas {s['critical']}, altas {s['high']}, medias {s['medium']}, bajas {s['low']})")
    for f in report["findings"]:
        loc = f"{f['file']}:{f['line']}" if f.get("file") else (f.get("region") or "")
        print(f"  {f['severity']:<8} {f['check_id']:<11} {f['resource']}  {loc}  · {f['evidence']}")
    for n in report["not_evaluated"]:
        print(f"  ⚠️  no evaluado: {n['area']} ({n['reason']})")
    print(f"[cloudguard] archivos en {out}")


def cmd_terraform(a) -> int:
    findings = scan_project(load_project(a.path))
    report = build_report(findings, "terraform", str(a.path), a.fail_on)
    _write(report, Path(a.out), build_sarif(findings))
    return 2 if blocks(findings, a.fail_on) else 0


def cmd_aws(a) -> int:
    session = boto3.Session(profile_name=a.profile) if a.profile else boto3.Session()
    sc = scan_account(session, regions=a.region, endpoint_url=a.endpoint_url)
    if sc.account is None and any(n["area"] == "sts" for n in sc.not_evaluated):
        print("[cloudguard] ERROR: no hay credenciales válidas de AWS (sts:GetCallerIdentity falló)", file=sys.stderr)
        return 1
    report = build_report(sc.findings, "aws", sc.account or "desconocida", a.fail_on, sc.regions,
                          sc.not_evaluated, sc.account)
    _write(report, Path(a.out), None)
    if sc.not_evaluated and a.strict:
        return 1
    return 2 if blocks(sc.findings, a.fail_on) else 0


def cmd_permissions(_a) -> int:
    print(POLICY_FILE.read_text(encoding="utf-8"))
    return 0


def cmd_checks(_a) -> int:
    for c in CHECKS.values():
        where = "+".join(w for w, ok in (("terraform", c.terraform), ("aws", c.runtime)) if ok)
        print(f"{c.id:<11} {c.severity:<8} {where:<14} {c.title}  [{c.reference}]")
    return 0


def cmd_lab(a) -> int:
    if a.action == "deploy":
        out = deploy_insecure(a.endpoint_url)
        print("[lab] infraestructura insegura desplegada en el emulador:", json.dumps(out))
    else:
        for line in remediate(a.endpoint_url):
            print("[lab] corregido →", line)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="cloudguard", description=__doc__)
    p.add_argument("--version", action="version", version=f"cloudguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("terraform", help="revisa archivos .tf antes de desplegar")
    t.add_argument("path", nargs="?", default=".")
    t.add_argument("--out", default="cloudguard-out")
    t.add_argument("--fail-on", choices=SEVERITIES, default="high")
    t.set_defaults(func=cmd_terraform)

    w = sub.add_parser("aws", help="revisa una cuenta de AWS ya desplegada (solo lectura)")
    w.add_argument("--profile")
    w.add_argument("--region", action="append", help="repetible; por defecto la del perfil")
    w.add_argument("--endpoint-url", help="para un emulador local, p. ej. http://localhost:5000")
    w.add_argument("--out", default="cloudguard-out")
    w.add_argument("--fail-on", choices=SEVERITIES, default="high")
    w.add_argument("--strict", action="store_true", help="código 1 si algún control no se pudo evaluar")
    w.set_defaults(func=cmd_aws)

    sub.add_parser("permissions", help="imprime la política IAM mínima que necesita CloudGuard").set_defaults(
        func=cmd_permissions)
    sub.add_parser("checks", help="lista los controles").set_defaults(func=cmd_checks)

    lab = sub.add_parser("lab", help="laboratorio en el emulador: deploy (inseguro) o remediate")
    lab.add_argument("action", choices=["deploy", "remediate"])
    lab.add_argument("--endpoint-url", required=True)
    lab.set_defaults(func=cmd_lab)
    return p


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (TerraformError, LabError, NoCredentialsError, BotoCoreError, OSError) as e:
        print(f"[cloudguard] ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
