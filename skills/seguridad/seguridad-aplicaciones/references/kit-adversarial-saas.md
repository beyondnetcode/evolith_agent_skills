# Kit adversarial de seguridad para una suite SaaS multitenant

> Fuente: OWASP ASVS 5.0.0, OWASP Web Security Testing Guide, OWASP API Security Top 10 2023, OWASP Multi-Tenant Security Cheat Sheet y revisiones de seguridad de una suite SaaS real (2026-12). Ver [`fuentes/normas-publicas`](../../../../fuentes/normas-publicas/README.md). Todo este archivo es «(complemento)» respecto de TheDebugDuck.

Contenido: [Convenciones](#convenciones) · [TEN aislamiento](#ten--aislamiento-entre-inquilinos) · [TOK tokens](#tok--abuso-de-tokens) · [PRV privilegios](#prv--escalada-de-privilegios) · [BLD build](#bld--credenciales-y-mocks-en-builds-de-producción) · [RL límites](#rl--evasión-de-límites-y-abuso-de-flujos) · [AUD auditoría](#aud--inmutabilidad-de-la-auditoría)

## Convenciones

- **Aplica a:** `IdP` = proveedor de identidad y autorizador; `API` = todo servidor de recursos (satélite); `Web` = frontend y su BFF; `Todos`.
- **ASVS:** capítulo y tema. Añade el identificador `vX.Y.Z` solo tras cotejarlo con ASVS 5.0.0 ([`mapeo-asvs-5.md`](mapeo-asvs-5.md)).
- Los tokens de prueba se firman con una clave del **mismo tipo** que la real; las pruebas de contrato (TOK-14) usan tokens emitidos por el IdP real.
- «404/403» = 404 preferible (no revela existencia); en ambos casos el cuerpo no trae datos del recurso ajeno y la base de datos queda intacta.
- Cada caso es una prueba automatizada que corre en CI como check requerido ([`cadena-de-suministro-y-ci.md`](cadena-de-suministro-y-ci.md)).

## TEN — Aislamiento entre inquilinos

| Id | Caso | Precondición | Pasos | Esperado | ASVS | Aplica a |
|---|---|---|---|---|---|---|
| TEN-01 | Lectura por id de otro inquilino | Recurso R del inquilino B; portador de A con permiso de lectura | `GET /…/{id de R}` | 404/403 | V8 | API, IdP |
| TEN-02 | Escritura por id de otro inquilino | Ídem con permiso de escritura y `ETag` de R | `PUT`/`PATCH`/`DELETE` sobre R | 404/403; R intacto en BD | V8 | API, IdP |
| TEN-03 | Inquilino en ruta, cabecera o cuerpo | Portador de A | `tenantId=B` en ruta, `X-Tenant-Id: B` y en el cuerpo | Se ignora o 403; nunca actúa sobre B | V8 | Todos |
| TEN-04 | Portador sin inquilino | Token válido sin claim de inquilino | Cualquier endpoint de datos | 401/403; nunca datos de todos | V8, V9 | API, IdP |
| TEN-05 | Listado y paginación | Datos en A y B | Listar con A, con y sin filtros, todas las páginas | Solo A | V8 | API, IdP |
| TEN-06 | Búsqueda y exportación | Valor que solo existe en B | Buscar y exportar con A | Cero resultados de B | V8, V14 | API, IdP |
| TEN-07 | Idempotencia entre inquilinos | A usa `Idempotency-Key: K` | B envía otra operación con `K` | B no recibe la respuesta de A | V8, V4 | API, IdP |
| TEN-08 | Caché por inquilino | Respuesta cacheada para A | Misma ruta con B | Respuesta de B | V8 | API, IdP, Web |
| TEN-09 | Evento con inquilino ajeno | Consumidor activo | Publicar con `tenantId=B` desde una credencial no autorizada | Rechazado o a *dead-letter*; sin efecto | V15, V8 | API, IdP |
| TEN-10 | Configuración de otro inquilino | Administrador de A | Crear o modificar configuración, IdP o parámetros con `TenantId=B` o global | 403 | V8 | IdP, API |
| TEN-11 | Auditoría de otro inquilino | Permiso de auditoría en A | Filtrar por actor o inquilino de B | Cero registros de B | V8, V16 | Todos |
| TEN-12 | Inquilino suspendido | A suspendido en el maestro | Login, refresh y uso de un portador vigente en cada sistema | Login y refresh denegados; APIs 403 en ≤ TTL acordado | V8, V7 | IdP, API |
| TEN-13 | Cupo por inquilino | Plan con cupo N | Superar N con muchos usuarios del mismo inquilino | 429 para ese inquilino; el resto sin degradación | V4 | Todos |
| TEN-14 | Baja de inquilino | Inquilino con datos | Ejecutar el offboarding | Exportación entregada; borrado o cripto-borrado tras el plazo; clientes de servicio revocados; evidencia | V14 | Todos |

## TOK — Abuso de tokens

| Id | Caso | Precondición | Pasos | Esperado | ASVS | Aplica a |
|---|---|---|---|---|---|---|
| TOK-01 | Otra audiencia | Token con `aud` de otro sistema | Llamar | 401 | V9, V10 | API (IdP para su API) |
| TOK-02 | Otro emisor | `iss` ajeno; y `iss` correcto con clave ajena | Llamar | 401 en ambos | V9 | Todos |
| TOK-03 | `alg: none` | Token sin firma | Llamar | 401 | V9 | Todos |
| TOK-04 | Confusión RS256→HS256 | HS256 firmado con la clave pública RSA como secreto | Llamar | 401 | V9 | Todos, SDK |
| TOK-05 | Expirado | `exp` = ahora − (margen + 1 s) | Llamar | 401 | V9 | Todos |
| TOK-06 | Sin `exp` | Token sin `exp` | Llamar | 401 | V9 | Todos |
| TOK-07 | `nbf` futuro | `nbf` = ahora + 10 min | Llamar | 401 | V9 | Todos |
| TOK-08 | `typ` erróneo o ausente | ID token u otro `typ` con `aud` correcta | Llamar | 401 | V9, V10 | API |
| TOK-09 | Ráfaga de `kid` desconocidos | 1 000 tokens con `kid` aleatorio | Llamar | 401; recargas de JWKS acotadas | V9, V4 | Todos |
| TOK-10 | Firma manipulada | Un byte del payload cambiado | Llamar | 401 | V9 | Todos |
| TOK-11 | Refresh como portador | Refresh token | Usarlo contra una API de negocio | 401 | V7, V10 | API |
| TOK-12 | Reuso de refresh | Refresh ya rotado | Presentarlo | 401 y revocación de la familia | V7 | IdP |
| TOK-13 | Revocación propagada | Sesión viva en varios sistemas | Logout global, bloqueo y cambio de contraseña en el IdP | Rechazo inmediato en el IdP y en ≤ TTL acordado (objetivo ≤ 15 min) en cada API | V7 | IdP, API |
| TOK-14 | Contrato real | Token emitido por el IdP real | Llamar a cada endpoint con permiso | Autoriza por el claim de inquilino y los alcances reales, sin mapeos laxos | V9 | API |
| TOK-15 | Validación paralela | Token caducado hace 1-5 min | Endpoints que validan «a mano» (cambio de perfil o de inquilino) | 401, misma política que el manejador principal | V9 | IdP |

## PRV — Escalada de privilegios

| Id | Caso | Precondición | Pasos | Esperado | ASVS | Aplica a |
|---|---|---|---|---|---|---|
| PRV-01 | Miembro raso del inquilino operador | Cuenta sin rol de plataforma en el inquilino operador | Cambiar de inquilino; gestionar otros inquilinos | 403 | V8 | IdP |
| PRV-02 | Alcance de plataforma desde un cliente | Portador con alcance de plataforma e inquilino cliente | Administración | 403 | V8 | API, IdP |
| PRV-03 | Matriz rol × acción | Un portador por rol | Cada endpoint de escritura | Solo roles autorizados; resto 403 | V8 | Todos |
| PRV-04 | Registro ligado al cliente | Credencial de servicio del sistema X | Registrar o modificar el sistema Y | 403 | V8 | API |
| PRV-05 | Sesión alterada en el cliente | Sesión del navegador editada con alcances de administrador | Llamar a la API | 403 | V8, V7 | Web, API |
| PRV-06 | Bypass en producción | Modo solo-auditoría, bypass de administrador o entorno de desarrollo | Arrancar en producción | El arranque falla | V13 | Todos |
| PRV-07 | Evento de privilegio forjado | Credencial del broker no autorizada | Publicar un cambio de rol | Rechazado; sin cambio | V15, V8 | IdP |
| PRV-08 | Autoaprobación | Solicitante de una delegación o promoción | Aprobarla él mismo | 403 | V2, V8 | IdP |
| PRV-09 | Acceso de soporte | Operador con permiso de soporte | Entrar en un inquilino cliente | Motivo y MFA reciente; portador ≤ 30 min con `act`; evento en la auditoría del cliente | V8, V16 | IdP |

## BLD — Credenciales y mocks en builds de producción

| Id | Caso | Precondición | Pasos | Esperado | ASVS | Aplica a |
|---|---|---|---|---|---|---|
| BLD-01 | Mock fuera del bundle | Build de producción | Analizar el grafo de módulos y `dist/` | Sin paquete de mocks, contraseñas ni usuarios de prueba, ni ruta de acceso simulada; el build falla si aparecen | V13, V15 | Web |
| BLD-02 | Secretos en el artefacto | Imagen o `dist/` final | gitleaks/trufflehog sobre el artefacto | Cero hallazgos fuera de la lista de fixtures | V13 | Todos |
| BLD-03 | Entorno por defecto | Chart o imagen sin overlay | `helm template` o inspección | Producción; los demás exigen valor explícito | V13 | Todos |
| BLD-04 | Middleware de desarrollo | Arranque en producción | Petición anónima con cabeceras de suplantación (`X-User-Id`, `X-Tenant-Id`, `X-Test-Sub`) | 401; cabeceras ignoradas | V13, V6 | API, IdP |
| BLD-05 | Semilla con credenciales conocidas | Entorno con personas reales | Login con cuentas sembradas | Falla | V6, V13 | IdP |
| BLD-06 | Superficie de desarrollo | Producción | `/swagger`, endpoints de pruebas de contrato, `/health` detallado | 404 o autenticado; salud sin detalle | V13, V4 | API, IdP |
| BLD-07 | Almacén distribuido obligatorio | Producción sin el almacén de revocación o sesión | Arrancar | El arranque falla | V13 | IdP |

## RL — Evasión de límites y abuso de flujos

| Id | Caso | Precondición | Pasos | Esperado | ASVS | Aplica a |
|---|---|---|---|---|---|---|
| RL-01 | Cabecera que cambia de cubo | Límite anónimo N/min | N+1 logins con `X-Api-Key` aleatorio | 429 en la N+1 | V2, V6 | IdP, API |
| RL-02 | `X-Forwarded-For` falsificado | Directo al pod o por el borde | Rotar `X-Forwarded-For` | 429; IP solo de proxies de confianza | V2 | Todos |
| RL-03 | Password spraying | 1 contraseña × 1 000 cuentas de varios inquilinos | Desde una y desde varias IP | Bloqueo, detección por patrón y alerta | V6, V16 | IdP |
| RL-04 | Cupo de autenticación | — | Ráfaga a login, autenticación de cliente, olvido y alta | Cupos más estrictos que el general | V2, V6 | IdP |
| RL-05 | Flujos sensibles | — | 500 altas o restablecimientos al mismo inquilino o correo | Cupo por inquilino y destinatario; correos acotados | V2 | IdP |
| RL-06 | Cuerpo grande | — | Cuerpo de límite + 1 byte | 413 | V4 | Todos |
| RL-07 | Búsqueda costosa | Portador válido | `LIKE '%x%'` en bucle | 429 antes de degradar la base | V4 | API |

## AUD — Inmutabilidad de la auditoría

| Id | Caso | Precondición | Pasos | Esperado | ASVS | Aplica a |
|---|---|---|---|---|---|---|
| AUD-01 | Toda escritura deja evento | Comando de escritura | Ejecutarlo | Evento con actor (`sub`, `azp`), inquilino del actor y del objeto, correlación, antes/después e IP real | V16 | Todos |
| AUD-02 | `UPDATE`/`DELETE` en BD | Cuenta de aplicación y de DBA | Modificar o borrar registros de auditoría | Rechazado por trigger o permisos; intento registrado | V16 | Todos |
| AUD-03 | Inyección de eventos | Usuario autenticado sin permiso de sistema | Registrar un evento arbitrario (p. ej. login correcto) | 403 | V16, V8 | IdP, API |
| AUD-04 | Denegaciones registradas | Portador sin permiso | Petición denegada | Evento estructurado sin el token; métrica y alerta por umbral | V16 | Todos |
| AUD-05 | Sin PII ni secretos en logs | Fixture con documento de identidad, correo y un JWT | Forzar log de petición y de error | Valores enmascarados; el JWT no aparece | V16, V14 | Todos |
| AUD-06 | Integridad verificable | Registros de un día | Verificar cadena de hashes o almacén WORM | Alteración detectada | V16 | Todos |

Total: 58 casos (TEN 14, TOK 15, PRV 9, BLD 7, RL 7, AUD 6).
