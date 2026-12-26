# CloudGuard

[![CI](https://github.com/carlosatencia27/cloudguard/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/cloudguard/actions/workflows/ci.yml)

> **In English:** an AWS security checker that reviews Terraform before deployment and the live account afterwards. It finds public buckets, open ports, admin permissions and unencrypted storage, and returns the Terraform snippet that fixes each one. Tested against an emulated AWS account (moto), not a real one.

**Seguridad de AWS antes y después de desplegar.** Revisa archivos Terraform en cada Pull Request y revisa la cuenta de
AWS ya desplegada. Detecta buckets públicos, puertos abiertos al mundo, permisos de administrador, discos y bases de
datos sin cifrar, y entrega el **fragmento de Terraform que lo corrige**.

> Parte del ecosistema de seguridad de la empresa ficticia **Acme Andina**. Sus reportes los consume **VulnTrack**.
> Probado solo en un emulador de AWS ([moto](https://github.com/getmoto/moto)) y en archivos de demostración.

## El problema

La mayoría de las filtraciones en la nube no vienen de un ataque sofisticado. Vienen de una configuración mal
puesta: un bucket público, un SSH abierto a internet, una política `"*"`. CloudGuard la detecta en dos momentos:

| Momento | Cómo | Para qué |
|---|---|---|
| **Antes de desplegar** | `cloudguard terraform` lee los `.tf` (sin credenciales ni `terraform plan`) | Bloquear el PR antes de que el error llegue a la nube |
| **Después de desplegar** | `cloudguard aws` consulta la cuenta con permisos **solo de lectura** | Detectar lo que se cambió a mano en la consola o lo que no está en Terraform |

## Demo en 5 minutos (sin cuenta de AWS)

```bash
docker compose up --build --abort-on-container-exit --exit-code-from lab
```

El laboratorio hace, en un emulador de AWS:

1. `terraform` sobre `demo/terraform/insecure`: **14 hallazgos, bloquea** (código 2)
2. `terraform` sobre `demo/terraform/secure`: **0 hallazgos, pasa** (código 0)
3. Despliega la infraestructura insegura en el emulador
4. `aws`: **15 hallazgos, bloquea**
5. Aplica las correcciones
6. `aws`: **0 hallazgos, pasa**

Los reportes quedan en `cloudguard-out/`. En Linux, crea antes la carpeta con `mkdir -m 777 cloudguard-out`: si la crea Docker, queda de root y el contenedor (que no corre como root) no puede escribir; los controles igual se ejecutan y te avisa.

## Controles

| ID | Severidad | Terraform | AWS | Control | Referencia |
|---|---|:-:|:-:|---|---|
| CG-S3-001 | Alta | ✅ | ✅ | Bucket sin bloqueo de acceso público | CIS AWS 2.1.4 |
| CG-S3-002 | Crítica | ✅ | ✅ | Bucket con ACL pública | CIS AWS 2.1.4 |
| CG-S3-003 | Crítica | ✅ | ✅ | Política de bucket con `Principal "*"` sin condición | CIS AWS 2.1.4 |
| CG-S3-004 | Baja | ✅ | ✅ | Bucket sin versionado | |
| CG-EC2-001 | Alta | ✅ | ✅ | SSH/RDP abierto a internet | CIS AWS 5.2/5.3 |
| CG-EC2-002 | Crítica | ✅ | ✅ | Todos los puertos abiertos a internet | CIS AWS 5.2 |
| CG-EC2-003 | Alta | ✅ | ✅ | Puerto de base de datos abierto a internet | |
| CG-EC2-004 | Media | ✅ | ✅ | Instancia sin IMDSv2 obligatorio | CIS AWS 5.6 |
| CG-EBS-001 | Media | ✅ | ✅ | Volumen EBS sin cifrar | CIS AWS 2.2.1 |
| CG-RDS-001 | Alta | ✅ | ✅ | RDS accesible públicamente | CIS AWS 2.3.3 |
| CG-RDS-002 | Media | ✅ | ✅ | RDS sin cifrado en reposo | CIS AWS 2.3.1 |
| CG-IAM-001 | Crítica | ✅ | ✅ | Política `Action "*"` sobre `Resource "*"` | CIS AWS 1.16 |
| CG-IAM-002 | Alta | | ✅ | Usuario con consola y sin MFA | CIS AWS 1.10 |
| CG-IAM-003 | Media | | ✅ | Access key activa con más de 90 días | CIS AWS 1.14 |
| CG-CT-001 | Media | | ✅ | Sin CloudTrail multi-región | CIS AWS 3.1 |
| CG-TF-001 | Alta | ✅ | | Contraseña o llave escrita en texto plano en Terraform | |

Entiende las tres formas de escribir políticas IAM (`jsonencode()`, heredoc JSON y `data "aws_iam_policy_document"`)
y las tres formas de escribir reglas de entrada (`ingress {}`, `aws_security_group_rule` y
`aws_vpc_security_group_ingress_rule`). No reporta un bucket con ACL pública si el bloqueo de acceso público la anula.

## Permisos mínimos

`cloudguard aws` solo necesita la política de [`iam/cloudguard-readonly-policy.json`](iam/cloudguard-readonly-policy.json)
(también con `cloudguard permissions`): 18 acciones de lectura, ninguna de escritura.

**Esto está probado, no solo documentado:** `test_scanner_uses_exactly_the_documented_read_only_permissions` registra
cada llamada a la API durante un análisis y verifica que (1) todas estén en la política y (2) la política no pida
ninguna que no se use. Si falta un permiso, el control queda como **"no evaluado"** con el motivo
(`AccessDenied`). Nunca se asume que está bien.

```bash
aws iam create-policy --policy-name CloudGuardReadOnly --policy-document file://iam/cloudguard-readonly-policy.json
cloudguard aws --profile auditoria --region us-east-1 --region sa-east-1
```

## En un Pull Request

```yaml
on: pull_request
permissions: { contents: read, security-events: write, actions: read }
jobs:
  cloudguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: carlosatencia27/cloudguard@main
        with: { path: infra/, fail-on: high }
```

Los hallazgos aparecen en *Security › Code scanning* con archivo y línea, y el resumen de la ejecución incluye cómo
corregir cada uno.

## Calidad: cómo sé que funciona

| Prueba | Resultado |
|---|---|
| Fallas puestas en `demo/terraform/insecure` (cada una marcada con `# CG-XXX` en su línea) | **14/14** detectadas en la línea exacta, **0** de más |
| `demo/terraform/secure` | **0** falsos positivos |
| Cuenta emulada insegura | 15 de 15 controles de AWS detectados (IAM-003 se prueba simulando el paso de 100 días) |
| Cuenta emulada después de corregir | **0** hallazgos |
| Sin permisos | Todos los controles quedan "no evaluado (AccessDenied)", ninguno como "bien" |
| Validación cruzada con otra herramienta | `demo/terraform/secure` también pasa SecureFlow (Trivy + Semgrep) sin bloqueos. En `insecure`, Trivy confirma las mismas fallas |
| Laboratorio de punta a punta | `docker compose up` (también en CI) |
| Pruebas automáticas | 21 |
| Escaneo de seguridad del propio repo en CI | Gitleaks, Semgrep y Trivy (`scripts/security-scan.sh`); la demo insegura es la única carpeta excluida (`.gitleaks.toml`) |

## Arquitectura

```mermaid
flowchart LR
  TF[.tf del PR] --> P[terraform.py<br/>python-hcl2]
  ACC[Cuenta AWS] -- solo lectura --> A[aws.py<br/>boto3]
  P & A --> C[checks.py<br/>catálogo + arreglo]
  C --> R[report.json]
  C --> S[SARIF]
  C --> M[Resumen Markdown]
  R --> VT[VulnTrack]
```

## Limitaciones y qué mejoraría

- **No evalúa expresiones de Terraform:** `count`, `for_each`, módulos remotos y variables se leen tal como están
  escritos. Para eso habría que analizar el JSON de `terraform plan`, que exige credenciales.
- **Solo AWS** y 16 controles. Faltan KMS, Lambda, EKS y CloudFront. El catálogo está pensado para crecer.
- **Una sola cuenta por ejecución.** En una organización habría que asumir un rol en cada cuenta.
- **El laboratorio usa moto**, que emula la API pero no el comportamiento de red. Antes de usarlo en serio, lo
  probaría en una cuenta de pruebas de la capa gratuita con la política de solo lectura.

## Licencia

MIT. Úsalo solo en cuentas y repositorios propios o con autorización.

---

**Created By: Carlos Atencia**
