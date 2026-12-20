# Modelo de amenazas (STRIDE): CloudGuard

**Activos:** las credenciales de AWS con las que corre, el inventario de debilidades que produce (es un mapa para un
atacante) y la decisión de bloqueo en el PR.

| STRIDE | Amenaza | Mitigación | Estado |
|---|---|---|---|
| **S**uplantación | Usar CloudGuard con credenciales de otra cuenta | Solo usa la sesión estándar de boto3 (perfil o rol). El reporte registra la cuenta (`sts:GetCallerIdentity`) | ✅ |
| **T**amperado | Un PR modifica el código de CloudGuard para que no detecte | En otros repos la Action se usa por referencia (tag o SHA), no desde el PR | ✅ |
| **T** | Terraform escrito para engañar al parser | Si el HCL no se puede leer, el resultado es error (código 1), nunca "sin hallazgos" | ✅ probado |
| **R**epudio | "No sabíamos que estaba público" | El reporte lleva fecha, cuenta, regiones y huella por hallazgo | ✅ |
| **I**nformación | Contraseñas del Terraform en reportes o logs | CG-TF-001 informa el atributo, nunca el valor. Una prueba verifica que no aparece en ninguna salida | ✅ probado |
| **I** | El reporte de la cuenta circula de más | Es un artefacto de CI con retención limitada. Va a VulnTrack, no a repos públicos | ⚠️ depende del uso |
| **D**enegación | Un repo con miles de `.tf` | Lectura local y sin red; el costo crece de forma lineal | ✅ |
| **E**levación | CloudGuard con permisos de escritura se usa para modificar la cuenta | Política de solo lectura. Una prueba verifica que no se llama a ninguna acción Put/Create/Delete/Update/Modify | ✅ probado |
| **E** | El laboratorio se ejecuta contra una cuenta real y crea recursos inseguros | `cloudguard lab` exige `--endpoint-url` local (localhost/moto) y rechaza cualquier otro | ✅ probado |
