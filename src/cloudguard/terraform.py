"""Análisis estático de Terraform (antes de desplegar). No ejecuta Terraform ni necesita credenciales."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import hcl2
from hcl2 import SerializationOptions

from .models import Finding

OPTS = SerializationOptions(with_meta=True, strip_string_quotes=True, with_comments=False,
                            explicit_blocks=False, preserve_heredocs=False)
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB",
            6379: "Redis", 9200: "Elasticsearch"}
PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
SECRET_ATTRS = {"password", "master_password", "secret", "secret_key", "access_key", "token", "api_key",
                "client_secret"}
REF = re.compile(r"\$\{?\s*(aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)")


class TerraformError(ValueError):
    pass


@dataclass
class Block:
    kind: str  # resource | data | provider
    type: str
    name: str
    body: dict
    file: str
    line: int

    @property
    def address(self) -> str:
        prefix = "data." if self.kind == "data" else ""
        return f"{prefix}{self.type}.{self.name}"


@dataclass
class Project:
    root: Path
    blocks: list[Block] = field(default_factory=list)

    def of(self, rtype: str, kind: str = "resource") -> list[Block]:
        return [b for b in self.blocks if b.type == rtype and b.kind == kind]

    def targeting(self, rtype: str, bucket: Block, attr: str = "bucket") -> list[Block]:
        """Recursos `rtype` cuyo atributo apunta a `bucket` (por referencia o por nombre literal)."""
        out = []
        literal = bucket.body.get("bucket")
        for b in self.of(rtype):
            v = str(b.body.get(attr, ""))
            m = REF.search(v)
            if (m and m.group(1) == bucket.type and m.group(2) == bucket.name) or (literal and v == literal):
                out.append(b)
        return out


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def load_project(path: str | Path) -> Project:
    root = Path(path)
    if root.is_file():
        files = [root]
        root = root.parent
    else:
        files = sorted(p for p in root.rglob("*.tf") if ".terraform" not in p.parts)
    if not files:
        raise TerraformError(f"no hay archivos .tf en {path}")
    proj = Project(root=root)
    for f in files:
        try:
            data = hcl2.loads(f.read_text(encoding="utf-8"), serialization_options=OPTS)
        except Exception as e:  # noqa: BLE001 - el parser lanza varios tipos
            raise TerraformError(f"{f}: no se pudo leer como HCL ({e})") from e
        rel = f.relative_to(root).as_posix()
        for kind in ("resource", "data"):
            for entry in _as_list(data.get(kind)):
                for rtype, named in entry.items():
                    for name, body in named.items():
                        proj.blocks.append(Block(kind, rtype, name, body, rel, int(body.get("__start_line__", 1))))
        for entry in _as_list(data.get("provider")):
            for ptype, body in entry.items():
                for b in _as_list(body):
                    proj.blocks.append(Block("provider", ptype, ptype, b, rel, int(b.get("__start_line__", 1))))
    return proj


# ---------- políticas IAM escritas con jsonencode(), heredoc JSON o aws_iam_policy_document ----------

def _hcl_object_to_json(text: str) -> str:
    """Convierte un literal de objeto HCL ({A = "x", B = [..]}) a JSON. Solo para literales simples."""
    out, i, in_str = [], 0, False
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "=" and text[i + 1:i + 2] != "=" and (not out or out[-1] not in "!<>="):
            j = len(out) - 1
            while j >= 0 and out[j] == " ":
                j -= 1
            k = j
            while k >= 0 and (out[k].isalnum() or out[k] in "_-:"):
                k -= 1
            ident = "".join(out[k + 1:j + 1])
            if ident and not ident.startswith('"'):
                del out[k + 1:]
                out.append(f'"{ident}"')
            out.append(":")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def parse_policy(value, project: Project | None = None) -> list[dict] | None:
    if isinstance(value, dict):
        return _as_list(value.get("Statement"))
    if not isinstance(value, str):
        return None
    v = value.strip()
    m = re.fullmatch(r"\$\{\s*jsonencode\((.*)\)\s*\}", v, flags=re.S)
    try:
        if m:
            return _as_list(json.loads(_hcl_object_to_json(m.group(1))).get("Statement"))
        if v.startswith("{"):
            return _as_list(json.loads(v).get("Statement"))
    except (ValueError, AttributeError):
        return None
    ref = re.search(r"data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json", v)
    if ref and project:
        for d in project.of("aws_iam_policy_document", kind="data"):
            if d.name == ref.group(1):
                return [{"Effect": s.get("effect", "Allow"), "Action": s.get("actions", []),
                         "Resource": s.get("resources", []), "NotAction": s.get("not_actions"),
                         "Principal": "*" if any(p.get("identifiers") == ["*"] for p in _as_list(s.get("principals")))
                         else None, "Condition": s.get("condition")}
                        for s in _as_list(d.body.get("statement"))]
    return None


def is_admin_statement(s: dict) -> bool:
    if str(s.get("Effect", "Allow")) != "Allow" or s.get("NotAction"):
        return False
    actions = [str(a) for a in _as_list(s.get("Action"))]
    resources = [str(r) for r in _as_list(s.get("Resource"))]
    return "*" in actions and "*" in resources


def is_public_principal(s: dict) -> bool:
    if str(s.get("Effect", "Allow")) != "Allow" or s.get("Condition"):
        return False
    p = s.get("Principal")
    if p == "*":
        return True
    if isinstance(p, dict):
        return any(x == "*" or x == ["*"] for x in p.values())
    return False


# ---------- controles ----------

def _first(v) -> dict:
    """Los bloques anidados llegan como lista de un elemento; devuelve el primero o {}."""
    if isinstance(v, list):
        v = v[0] if v else {}
    return v if isinstance(v, dict) else {}


def _fmt(v) -> str:
    return str(v).lower() if isinstance(v, bool) else str(v)


def _true(v) -> bool:
    return v is True or str(v).lower() == "true"


def _pab(project: Project, bucket: Block) -> dict:
    flags = {}
    for p in project.targeting("aws_s3_bucket_public_access_block", bucket):
        for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            flags[k] = flags.get(k) or _true(p.body.get(k))
    return flags


def _ingress_rules(project: Project):
    """Normaliza las 3 formas de escribir reglas de entrada: (bloque, línea, from, to, proto, cidrs)."""
    for sg in project.of("aws_security_group"):
        for ing in _as_list(sg.body.get("ingress")):
            cidrs = _as_list(ing.get("cidr_blocks")) + _as_list(ing.get("ipv6_cidr_blocks"))
            yield sg, int(ing.get("__start_line__", sg.line)), ing.get("from_port"), ing.get("to_port"), \
                str(ing.get("protocol", "tcp")), cidrs
    for r in project.of("aws_security_group_rule"):
        if r.body.get("type") == "ingress":
            cidrs = _as_list(r.body.get("cidr_blocks")) + _as_list(r.body.get("ipv6_cidr_blocks"))
            yield r, r.line, r.body.get("from_port"), r.body.get("to_port"), str(r.body.get("protocol", "tcp")), cidrs
    for r in project.of("aws_vpc_security_group_ingress_rule"):
        cidrs = [c for c in (r.body.get("cidr_ipv4"), r.body.get("cidr_ipv6")) if c]
        yield r, r.line, r.body.get("from_port"), r.body.get("to_port"), str(r.body.get("ip_protocol", "tcp")), cidrs


def classify_ingress(from_port, to_port, protocol: str, cidrs: list) -> list[tuple[str, str]]:
    """Devuelve [(check_id, evidencia)] para una regla de entrada. Compartido con el análisis en AWS."""
    open_to = [c for c in cidrs if c in ("0.0.0.0/0", "::/0")]
    if not open_to:
        return []
    who = ", ".join(open_to)
    try:
        lo, hi = int(from_port or 0), int(to_port or 0)
    except (TypeError, ValueError):
        return []
    if protocol in ("-1", "all") or (lo <= 0 and hi >= 65535):
        return [("CG-EC2-002", f"todos los puertos abiertos a {who}")]
    out = []
    for port, name in ADMIN_PORTS.items():
        if lo <= port <= hi:
            out.append(("CG-EC2-001", f"{name} ({port}/{protocol}) abierto a {who}"))
    for port, name in DB_PORTS.items():
        if lo <= port <= hi:
            out.append(("CG-EC2-003", f"{name} ({port}/{protocol}) abierto a {who}"))
    return out


def scan_project(project: Project) -> list[Finding]:
    out: list[Finding] = []

    def add(cid, b: Block, evidence, line=None):
        out.append(Finding(cid, "terraform", b.address, evidence, b.file, line or b.line))

    for bucket in project.of("aws_s3_bucket"):
        flags = _pab(project, bucket)
        missing = [k for k in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                               "restrict_public_buckets") if not flags.get(k)]
        if missing:
            add("CG-S3-001", bucket, "faltan en aws_s3_bucket_public_access_block: " + ", ".join(missing))
        acls = [(bucket, bucket.body.get("acl"))] + [(a, a.body.get("acl")) for a in
                                                     project.targeting("aws_s3_bucket_acl", bucket)]
        if not (flags.get("ignore_public_acls") or flags.get("block_public_acls")):
            for blk, acl in acls:
                if acl in PUBLIC_ACLS:
                    add("CG-S3-002", blk, f'acl = "{acl}"')
        if not (flags.get("block_public_policy") or flags.get("restrict_public_buckets")):
            for pol in project.targeting("aws_s3_bucket_policy", bucket):
                for s in parse_policy(pol.body.get("policy"), project) or []:
                    if is_public_principal(s):
                        add("CG-S3-003", pol, f"Allow a Principal \"*\" sin condición: {s.get('Action')}")
                        break
        versioned = any(str(_first(v.body.get("versioning_configuration")).get("status")) == "Enabled"
                        for v in project.targeting("aws_s3_bucket_versioning", bucket))
        if not versioned and not _true(_first(bucket.body.get("versioning")).get("enabled")):
            add("CG-S3-004", bucket, "no hay aws_s3_bucket_versioning con status = \"Enabled\"")

    for blk, line, lo, hi, proto, cidrs in _ingress_rules(project):
        for cid, ev in classify_ingress(lo, hi, proto, cidrs):
            add(cid, blk, ev, line)

    ebs_default = any(_true(b.body.get("enabled", True)) for b in project.of("aws_ebs_encryption_by_default"))
    for kind in ("aws_instance", "aws_launch_template"):
        for inst in project.of(kind):
            md = _first(inst.body.get("metadata_options"))
            if md.get("http_tokens") != "required":
                add("CG-EC2-004", inst, f"metadata_options.http_tokens = {md.get('http_tokens', 'sin definir (optional)')}")
            if kind == "aws_instance" and not ebs_default:
                root = _first(inst.body.get("root_block_device"))
                if not _true(root.get("encrypted")):
                    add("CG-EBS-001", inst, f"root_block_device.encrypted = {_fmt(root.get('encrypted', 'sin definir'))}")
    if not ebs_default:
        for vol in project.of("aws_ebs_volume"):
            if not _true(vol.body.get("encrypted")):
                add("CG-EBS-001", vol, f"encrypted = {_fmt(vol.body.get('encrypted', 'sin definir'))}")

    for db in project.of("aws_db_instance") + project.of("aws_rds_cluster"):
        if _true(db.body.get("publicly_accessible")):
            add("CG-RDS-001", db, "publicly_accessible = true")
        if not _true(db.body.get("storage_encrypted")):
            add("CG-RDS-002", db, f"storage_encrypted = {_fmt(db.body.get('storage_encrypted', 'sin definir (false)'))}")

    for rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        for pol in project.of(rtype):
            stmts = parse_policy(pol.body.get("policy"), project)
            if stmts and any(is_admin_statement(s) for s in stmts):
                add("CG-IAM-001", pol, 'Effect = "Allow", Action = "*", Resource = "*"')

    for b in project.blocks:
        if b.kind == "data":
            continue
        for k, v in b.body.items():
            if k in SECRET_ATTRS and isinstance(v, str) and v and "${" not in v:
                add("CG-TF-001", b, f"{k} tiene un valor literal (no se muestra)")
    return out
