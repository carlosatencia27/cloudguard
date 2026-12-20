#!/bin/sh
# Demo completa en el emulador: Terraform inseguro → despliegue inseguro → detección → corrección → verificación.
set -u
E="${AWS_ENDPOINT_URL:-http://moto:5000}"
echo "== 1. Antes de desplegar: Terraform inseguro (debe bloquear) =="
cloudguard terraform demo/terraform/insecure --out /out/terraform-insecure; echo "código: $?"
echo "== 2. Antes de desplegar: Terraform corregido (debe pasar) =="
cloudguard terraform demo/terraform/secure --out /out/terraform-secure; echo "código: $?"
echo "== 3. Se despliega la infraestructura insegura en el emulador =="
cloudguard lab deploy --endpoint-url "$E" || exit 1
echo "== 4. Después de desplegar: la cuenta (debe bloquear) =="
cloudguard aws --endpoint-url "$E" --out /out/aws-before; echo "código: $?"
echo "== 5. Se corrige =="
cloudguard lab remediate --endpoint-url "$E" || exit 1
echo "== 6. Verificación (debe pasar) =="
cloudguard aws --endpoint-url "$E" --out /out/aws-after; code=$?; echo "código: $code"
exit $code
