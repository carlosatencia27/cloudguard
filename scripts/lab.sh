#!/bin/sh
# Demo completa en el emulador: Terraform inseguro → despliegue inseguro → detección → corrección → verificación.
# Cada paso comprueba su código de salida (0 = pasa, 2 = bloquea). Si uno no da lo esperado, el laboratorio falla.
set -u
E="${AWS_ENDPOINT_URL:-http://moto:5000}"
# Los reportes se escriben dentro del contenedor y al final se copian a ./cloudguard-out (montado en /out).
# Así los controles no dependen de los permisos de la carpeta del equipo (en Linux Docker la crea como root).
OUT=/tmp/cloudguard-out
mkdir -p "$OUT"
fallas=0
espera() {  # espera <código esperado> <código obtenido> <paso>
  if [ "$2" -eq "$1" ]; then echo "código: $2 (esperado $1) OK"
  else echo "código: $2 pero se esperaba $1 → FALLA en: $3"; fallas=$((fallas + 1)); fi
}
echo "== 1. Antes de desplegar: Terraform inseguro (debe bloquear) =="
cloudguard terraform demo/terraform/insecure --out "$OUT"/terraform-insecure; espera 2 $? "Terraform inseguro"
echo "== 2. Antes de desplegar: Terraform corregido (debe pasar) =="
cloudguard terraform demo/terraform/secure --out "$OUT"/terraform-secure; espera 0 $? "Terraform corregido"
echo "== 3. Se despliega la infraestructura insegura en el emulador =="
cloudguard lab deploy --endpoint-url "$E" || exit 1
echo "== 4. Después de desplegar: la cuenta (debe bloquear) =="
cloudguard aws --endpoint-url "$E" --out "$OUT"/aws-before; espera 2 $? "cuenta insegura"
echo "== 5. Se corrige =="
cloudguard lab remediate --endpoint-url "$E" || exit 1
echo "== 6. Verificación (debe pasar) =="
cloudguard aws --endpoint-url "$E" --out "$OUT"/aws-after; espera 0 $? "cuenta corregida"
if cp -r "$OUT"/. /out/ 2>/dev/null; then echo "reportes copiados a ./cloudguard-out"
else echo "aviso: no se pudo escribir ./cloudguard-out; en Linux créala antes con: mkdir -m 777 cloudguard-out"; fi
if [ "$fallas" -ne 0 ]; then echo "laboratorio: $fallas paso(s) no dieron lo esperado"; exit 1; fi
echo "laboratorio: los 4 controles dieron lo esperado"
