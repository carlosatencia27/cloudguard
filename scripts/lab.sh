#!/bin/sh
# Demo completa en el emulador: Terraform inseguro → despliegue inseguro → detección → corrección → verificación.
# Cada paso comprueba su código de salida (0 = pasa, 2 = bloquea). Si uno no da lo esperado, el laboratorio falla.
set -u
E="${AWS_ENDPOINT_URL:-http://moto:5000}"
fallas=0
espera() {  # espera <código esperado> <código obtenido> <paso>
  if [ "$2" -eq "$1" ]; then echo "código: $2 (esperado $1) OK"
  else echo "código: $2 pero se esperaba $1 → FALLA en: $3"; fallas=$((fallas + 1)); fi
}
echo "== 1. Antes de desplegar: Terraform inseguro (debe bloquear) =="
cloudguard terraform demo/terraform/insecure --out /out/terraform-insecure; espera 2 $? "Terraform inseguro"
echo "== 2. Antes de desplegar: Terraform corregido (debe pasar) =="
cloudguard terraform demo/terraform/secure --out /out/terraform-secure; espera 0 $? "Terraform corregido"
echo "== 3. Se despliega la infraestructura insegura en el emulador =="
cloudguard lab deploy --endpoint-url "$E" || exit 1
echo "== 4. Después de desplegar: la cuenta (debe bloquear) =="
cloudguard aws --endpoint-url "$E" --out /out/aws-before; espera 2 $? "cuenta insegura"
echo "== 5. Se corrige =="
cloudguard lab remediate --endpoint-url "$E" || exit 1
echo "== 6. Verificación (debe pasar) =="
cloudguard aws --endpoint-url "$E" --out /out/aws-after; espera 0 $? "cuenta corregida"
if [ "$fallas" -ne 0 ]; then echo "laboratorio: $fallas paso(s) no dieron lo esperado"; exit 1; fi
echo "laboratorio: los 4 controles dieron lo esperado"
